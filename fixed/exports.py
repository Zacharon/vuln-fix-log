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
# Windows reserved device basenames. "NUL.zip" still names the device there,
# so a label that is exactly one of these is rejected whatever its case.
_RESERVED_DEVICE_NAMES = (
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{digit}" for digit in "123456789"}
    | {f"LPT{digit}" for digit in "123456789"}
)


@dataclass(frozen=True)
class ExportResult:
    archive: str
    log: str
    # (name, reason) for every entry left out of the archive. A partial
    # archive is never reported as a plain success.
    skipped: tuple = ()


def _valid_label(label):
    return bool(_LABEL.fullmatch(label)) and label.upper() not in _RESERVED_DEVICE_NAMES


def _ticket_dir(storage_dir, ticket_id):
    # The same rule as the fixed attachment store: the ticket folder must be a
    # real directory at <resolved storage root>/<ticket id>, so a symlinked
    # ticket folder is refused. Duplicated rather than shared, because this fix
    # lands on its own branch, where the attachment store is still the
    # vulnerable copy.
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
    skipped = []
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name in names:
            # zipfile follows a file symlink, so each entry is resolved first.
            resolved = (folder / name).resolve()
            if resolved.parent != folder:
                skipped.append((name, "resolves outside the ticket folder"))
                continue
            if not resolved.is_file():
                skipped.append((name, "not a regular file"))
                continue
            # Archive the path that was checked, not the original entry.
            bundle.write(resolved, arcname=f"{ticket.id}/{name}")
            added += 1
    log = f"added {added} file(s)"
    if skipped:
        log += f"; skipped {len(skipped)}: " + ", ".join(
            f"{name} ({reason})" for name, reason in skipped
        )
    return ExportResult(archive=archive, log=log, skipped=tuple(skipped))
