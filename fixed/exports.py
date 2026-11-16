"""Export a ticket's attachments as a zip archive."""

import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .errors import InvalidInput
from .tickets import get_ticket

# The label becomes a file name, so it is limited to characters that are safe
# in one on every platform.
_LABEL = re.compile(r"[A-Za-z0-9_-]{1,64}")
# Windows reserved device basenames. "NUL.zip" still names the device, so a
# label that is one of these is rejected even though it matches _LABEL. Caught
# after cross-vendor review; the first fix allowed these.
_RESERVED_DEVICE_NAMES = (
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{digit}" for digit in "123456789"}
    | {f"LPT{digit}" for digit in "123456789"}
)


@dataclass(frozen=True)
class ExportResult:
    archive: str
    log: str


def _valid_label(label):
    return bool(_LABEL.fullmatch(label)) and label.upper() not in _RESERVED_DEVICE_NAMES


def _ticket_dir(storage_dir, ticket_id):
    # F-06 fix, completed after cross-vendor review: confine the export to a
    # real ticket folder directly under the storage root, the same rule the
    # fixed attachment store applies, so a symlinked ticket directory is
    # refused instead of exported. The logic is duplicated rather than shared,
    # because this fix lands on its own branch where the attachment store is
    # still the vulnerable copy.
    root = Path(storage_dir).resolve()
    expected = root / str(ticket_id)
    if expected.resolve() != expected:
        raise InvalidInput("ticket storage folder must be a real directory in the store")
    return expected


def export_ticket(conn, user, ticket_id, label, storage_dir, export_dir):
    """Write <export_dir>/<label>.zip holding the ticket's attachments."""
    ticket = get_ticket(conn, user, ticket_id)
    if not _valid_label(label):
        raise InvalidInput(
            "export label must be letters, digits, _ or -, and not a device name"
        )
    folder = _ticket_dir(storage_dir, ticket.id)
    os.makedirs(export_dir, exist_ok=True)
    archive = os.path.join(export_dir, f"{label}.zip")
    # F-06 fix: no shell and no child process. The archive is written with the
    # zipfile module in this process, so no text is parsed as a command.
    names = sorted(os.listdir(folder)) if folder.is_dir() else []
    added = 0
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name in names:
            entry = folder / name
            # zipfile follows a file symlink, so an entry whose real path
            # leaves the ticket folder is skipped instead of being leaked.
            if entry.resolve().parent != folder:
                continue
            bundle.write(entry, arcname=f"{ticket.id}/{name}")
            added += 1
    return ExportResult(archive=archive, log=f"added {added} file(s)")
