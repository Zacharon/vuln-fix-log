"""Create, read, list and close tickets."""

from dataclasses import dataclass

from .errors import NotFound


@dataclass(frozen=True)
class Ticket:
    id: int
    owner_id: int
    title: str
    body: str
    status: str


def _to_ticket(row):
    return Ticket(
        id=row["id"],
        owner_id=row["owner_id"],
        title=row["title"],
        body=row["body"],
        status=row["status"],
    )


def create_ticket(conn, user, title, body):
    cursor = conn.execute(
        "INSERT INTO tickets (owner_id, title, body) VALUES (?, ?, ?)",
        (user.id, title, body),
    )
    conn.commit()
    return get_ticket(conn, user, cursor.lastrowid)


def list_tickets(conn, user):
    """Customers see their own tickets. Agents see every ticket."""
    if user.role == "agent":
        rows = conn.execute(
            "SELECT id, owner_id, title, body, status FROM tickets ORDER BY id"
        )
    else:
        rows = conn.execute(
            "SELECT id, owner_id, title, body, status FROM tickets "
            "WHERE owner_id = ? ORDER BY id",
            (user.id,),
        )
    return [_to_ticket(row) for row in rows]


def get_ticket(conn, user, ticket_id):
    """Load one ticket for the caller.

    Attachments, exports and close_ticket all load the ticket through this
    function, so whatever access rule it applies is the rule for all of them.
    """
    row = conn.execute(
        "SELECT id, owner_id, title, body, status FROM tickets WHERE id = ?",
        (ticket_id,),
    ).fetchone()
    # F-03: the caller chooses ticket_id and nothing checks that the ticket
    # is theirs. Any logged-in user can read any ticket by counting upwards.
    if row is None:
        raise NotFound(f"ticket {ticket_id} not found")
    return _to_ticket(row)


def close_ticket(conn, user, ticket_id):
    ticket = get_ticket(conn, user, ticket_id)
    conn.execute("UPDATE tickets SET status = 'closed' WHERE id = ?", (ticket.id,))
    conn.commit()
    return get_ticket(conn, user, ticket.id)
