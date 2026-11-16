"""Files attached to a ticket, stored at <storage_dir>/<ticket id>/<name>."""

import os

from .errors import NotFound
from .tickets import get_ticket


def _attachment_path(storage_dir, ticket_id, filename):
    # F-05: ``filename`` comes from the caller and is joined unchecked, so
    # "../" segments or an absolute path leave the ticket's folder.
    return os.path.join(storage_dir, str(ticket_id), filename)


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
    folder = os.path.join(storage_dir, str(ticket.id))
    if not os.path.isdir(folder):
        return []
    return sorted(os.listdir(folder))
