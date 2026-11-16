"""Export a ticket's attachments as a zip archive."""

import os
import subprocess
import sys
from dataclasses import dataclass

from .tickets import get_ticket


@dataclass(frozen=True)
class ExportResult:
    archive: str
    log: str


def export_ticket(conn, user, ticket_id, label, storage_dir, export_dir):
    """Write <export_dir>/<label>.zip holding the ticket's attachments."""
    ticket = get_ticket(conn, user, ticket_id)
    os.makedirs(export_dir, exist_ok=True)
    archive = os.path.join(export_dir, f"{label}.zip")
    source = os.path.join(storage_dir, str(ticket.id))
    # F-06: ``label`` comes from the caller and ends up inside a command
    # line that a shell parses, so shell syntax in it runs as commands.
    command = f'"{sys.executable}" -m zipfile -c {archive} {source}'
    completed = subprocess.run(command, shell=True, capture_output=True, text=True)
    return ExportResult(archive=archive, log=completed.stdout + completed.stderr)
