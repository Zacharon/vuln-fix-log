"""A throwaway copy of the app for one exploit or one test.

A sandbox is one variant of the app (``vulnerable`` or ``fixed``) with a
freshly seeded in-memory database, a temporary data directory and the
environment a deployment would set. Nothing in it outlives the ``with``
block, and nothing in it is reachable from a network.
"""

import importlib
import os
import secrets
import shutil
import tempfile
from pathlib import Path

VARIANTS = ("vulnerable", "fixed")
MODULES = (
    "errors",
    "db",
    "auth",
    "tickets",
    "search",
    "attachments",
    "exports",
    "webhooks",
    "seed",
)
API_KEY_ENV = "TICKETDESK_NOTIFY_API_KEY"
CANARY = b"CANARY synthetic server file kept outside the attachment store\n"

# Seeding hashes three passwords, which is slow by design in the fixed
# variant. The seeded database is built once per variant and copied.
_seeded = {}


class Variant:
    """The modules of one variant, reachable as attributes."""

    def __init__(self, name):
        if name not in VARIANTS:
            raise ValueError(f"unknown variant {name!r}; expected one of {VARIANTS}")
        self.name = name
        for module in MODULES:
            setattr(self, module, importlib.import_module(f"{name}.{module}"))

    @property
    def source_dir(self):
        return Path(self.errors.__file__).resolve().parent


# Where an attacker finds a key that was once committed. In a real repository
# that is the git history. Here vulnerable/ plays that part: it is the code as
# it was before the fix.
HISTORY_DIR = Path(__file__).resolve().parent.parent / "vulnerable"


def _seeded_database(variant):
    if variant.name not in _seeded:
        conn = variant.db.connect()
        variant.db.init_schema(conn)
        variant.seed.seed(conn)
        _seeded[variant.name] = conn.serialize()
        conn.close()
    return _seeded[variant.name]


class Sandbox:
    """Context manager holding one seeded app instance."""

    def __init__(self, variant_name, api_key=None):
        self.variant = Variant(variant_name)
        # The key this deployment is configured with. Random per sandbox
        # unless a test passes one in.
        self.api_key = api_key if api_key is not None else secrets.token_hex(24)
        self.root = None
        self.conn = None
        self._saved_env = None

    def __enter__(self):
        self.root = Path(tempfile.mkdtemp(prefix="ticketdesk-")).resolve()
        self.storage_dir = self.root / "data" / "attachments"
        self.export_dir = self.root / "data" / "exports"
        self.storage_dir.mkdir(parents=True)
        self.export_dir.mkdir(parents=True)
        self.canary_path = self.root / "data" / "server-config.txt"
        self.canary_path.write_bytes(CANARY)

        self._saved_env = os.environ.get(API_KEY_ENV)
        os.environ[API_KEY_ENV] = self.api_key

        self.conn = self.variant.db.connect()
        self.conn.deserialize(_seeded_database(self.variant))
        self.users = {
            row["username"]: self.variant.db.User(
                id=row["id"], username=row["username"], role=row["role"]
            )
            for row in self.conn.execute("SELECT id, username, role FROM users")
        }
        # One ordinary attachment each for alice (ticket 1) and bob (ticket 3).
        self.variant.attachments.save_attachment(
            self.conn, self.users["alice"], 1, "boot-log.txt",
            b"alice boot log (synthetic)\n", str(self.storage_dir),
        )
        self.variant.attachments.save_attachment(
            self.conn, self.users["bob"], 3, "screenshot.txt",
            b"bob screenshot placeholder (synthetic)\n", str(self.storage_dir),
        )
        return self

    def __exit__(self, *exc_info):
        if self.conn is not None:
            self.conn.close()
        if self._saved_env is None:
            os.environ.pop(API_KEY_ENV, None)
        else:
            os.environ[API_KEY_ENV] = self._saved_env
        shutil.rmtree(self.root, ignore_errors=True)
        return False

    def ticket_status(self, ticket_id):
        row = self.conn.execute(
            "SELECT status FROM tickets WHERE id = ?", (ticket_id,)
        ).fetchone()
        return row["status"]
