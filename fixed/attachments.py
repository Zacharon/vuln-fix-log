"""Files attached to a ticket, stored at <storage_dir>/<ticket id>/<name>."""

import os
from pathlib import Path

from .errors import InvalidInput, NotFound
from .tickets import get_ticket


def _ticket_dir(storage_dir, ticket_id):
    # F-05 fix, completed after cross-vendor review: the ticket folder must be
    # a real directory whose name is the ticket id directly under the resolved
    # storage root. Resolve the parent first, then compare the final location
    # with where it is expected to be. If the ticket folder is itself a
    # symlink to another ticket's folder, its resolved path differs from the
    # expected one and it is refused, so a pre-planted linked directory cannot
    # stand in for a real one. The first fix trusted the resolved folder and
    # missed this.
    root = Path(storage_dir).resolve()
    expected = root / str(ticket_id)
    if expected.resolve() != expected:
        raise InvalidInput("ticket storage folder must be a real directory in the store")
    return expected


def _attachment_path(storage_dir, ticket_id, filename):
    # Resolve the final path, then require it to sit directly inside the
    # ticket's real folder. The check is on where the path really lands, so a
    # file name that is itself a symlink out of the folder is refused too.
    folder = _ticket_dir(storage_dir, ticket_id)
    candidate = (folder / filename).resolve()
    if candidate.parent != folder:
        raise InvalidInput("attachment name must be a plain file name")
    return str(candidate)


def save_attachment(conn, user, ticket_id, filename, data, storage_dir):
    ticket = get_ticket(conn, user, ticket_id)
    os.makedirs(os.path.join(storage_dir, str(ticket.id)), exist_ok=True)
    path = _attachment_path(storage_dir, ticket.id, filename)
    with open(path, "wb") as handle:
        handle.write(data)
    return filename


def read_attachment(conn, user, ticket_id, filename, storage_dir):
    ticket = get_ticket(conn, user, ticket_id)
    path = _attachment_path(storage_dir, ticket.id, filename)
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        raise NotFound(f"attachment {filename!r} not found") from None


def list_attachments(conn, user, ticket_id, storage_dir):
    ticket = get_ticket(conn, user, ticket_id)
    folder = _ticket_dir(storage_dir, ticket.id)
    if not folder.is_dir():
        return []
    return sorted(os.listdir(folder))
