"""Files attached to a ticket, stored at <storage_dir>/<ticket id>/<name>."""

import os
from pathlib import Path

from .errors import InvalidInput, NotFound
from .tickets import get_ticket


def _ticket_dir(storage_dir, ticket_id):
    """The ticket's folder path, which must resolve to its expected place.

    F-05 fix. The expected place is <resolved storage root>/<ticket id>. A
    folder that is itself a symlink resolves somewhere else and is refused.
    The folder need not exist yet (save creates it) and is not checked to be
    a directory here; reading through a path that is not one fails, and
    listing it returns nothing.
    """
    root = Path(storage_dir).resolve()
    expected = root / str(ticket_id)
    if expected.resolve() != expected:
        raise InvalidInput("ticket storage folder must be a real directory in the store")
    return expected


def _attachment_path(storage_dir, ticket_id, filename):
    """Resolve <ticket folder>/<filename> and require it to stay in the folder.

    The check is on where the path really lands, not on which characters the
    name contains. A file name that is a symlink to a file in the same folder
    resolves inside it and is allowed. One that resolves anywhere else is
    refused. A hard link cannot be told apart from an ordinary file and passes.
    """
    folder = _ticket_dir(storage_dir, ticket_id)
    candidate = (folder / filename).resolve()
    if candidate.parent != folder:
        raise InvalidInput("attachment name must be a plain file name")
    return str(candidate)


def save_attachment(conn, user, ticket_id, filename, data, storage_dir):
    ticket = get_ticket(conn, user, ticket_id)
    # Check the folder before creating it, so nothing is created through a
    # path that has not been validated.
    _ticket_dir(storage_dir, ticket.id).mkdir(parents=True, exist_ok=True)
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
