"""Free-text ticket search."""


def search_tickets(conn, user, term):
    """Return tickets whose title or body contains ``term``.

    Customers search their own tickets. Agents search every ticket.
    """
    # F-01 fix: the SQL text is constant and ``term`` travels as a bound
    # parameter, so SQLite never parses it as SQL, whatever it contains.
    pattern = f"%{term}%"
    if user.role == "agent":
        rows = conn.execute(
            "SELECT id, title, body, status FROM tickets "
            "WHERE (title LIKE ? OR body LIKE ?) ORDER BY id",
            (pattern, pattern),
        )
    else:
        rows = conn.execute(
            "SELECT id, title, body, status FROM tickets "
            "WHERE owner_id = ? "
            "AND (title LIKE ? OR body LIKE ?) ORDER BY id",
            (user.id, pattern, pattern),
        )
    return [
        {"id": row[0], "title": row[1], "body": row[2], "status": row[3]}
        for row in rows
    ]
