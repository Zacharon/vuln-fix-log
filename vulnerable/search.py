"""Free-text ticket search."""


def search_tickets(conn, user, term):
    """Return tickets whose title or body contains ``term``.

    Customers search their own tickets. Agents search every ticket.
    """
    # F-01: ``term`` comes from the caller and is formatted into the SQL
    # text, so a quote in it ends the string and the rest runs as SQL.
    if user.role == "agent":
        query = (
            "SELECT id, title, body, status FROM tickets "
            f"WHERE (title LIKE '%{term}%' OR body LIKE '%{term}%') ORDER BY id"
        )
    else:
        query = (
            "SELECT id, title, body, status FROM tickets "
            f"WHERE owner_id = {user.id} "
            f"AND (title LIKE '%{term}%' OR body LIKE '%{term}%') ORDER BY id"
        )
    rows = conn.execute(query)
    return [
        {"id": row[0], "title": row[1], "body": row[2], "status": row[3]}
        for row in rows
    ]
