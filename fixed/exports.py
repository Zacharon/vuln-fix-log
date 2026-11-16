"""Export a ticket's attachments as a zip archive."""

import os
import re
import zipfile
from dataclasses import dataclass

from .errors import InvalidInput
from .tickets import get_ticket

# The label becomes a file name, so it is limited to characters that are
# safe in one on every platform.
_LABEL = re.compile(r"[A-Za-z0-9_-]{1,64}")


@dataclass(frozen=True)
class ExportResult:
    archive: str
    log: str


def export_ticket(conn, user, ticket_id, label, storage_dir, export_dir):
    """Write <export_dir>/<label>.zip holding the ticket's attachments."""
    ticket = get_ticket(conn, user, ticket_id)
    if not _LABEL.fullmatch(label):
        raise InvalidInput("export label may use only letters, digits, _ and -")
    os.makedirs(export_dir, exist_ok=True)
    archive = os.path.join(export_dir, f"{label}.zip")
    source = os.path.join(storage_dir, str(ticket.id))
    # F-06 fix: no shell and no child process. The archive is written with
    # the zipfile module in this process, so no text is parsed as a command.
    names = sorted(os.listdir(source)) if os.path.isdir(source) else []
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name in names:
            bundle.write(os.path.join(source, name), arcname=f"{ticket.id}/{name}")
    return ExportResult(archive=archive, log=f"added {len(names)} file(s)")
