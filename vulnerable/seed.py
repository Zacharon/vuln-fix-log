"""Synthetic demo data. No real people, accounts or secrets."""

from . import auth, tickets

# (username, role, password). The passwords are weak on purpose: they are
# what a leaked table usually contains, and the F-04 exploit needs that.
USERS = (
    ("alice", "customer", "sunshine"),
    ("bob", "customer", "letmein"),
    ("carol", "agent", "trustno1"),
)

# (owner, title, body)
TICKETS = (
    (
        "alice",
        "Laptop won't boot after update",
        "Stuck on the vendor logo since the Tuesday patch.",
    ),
    (
        "alice",
        "Door badge replacement",
        "Lost my badge. Security issued temporary door code 4821 (synthetic).",
    ),
    (
        "bob",
        "Payroll portal locked",
        "Locked out after three tries. Employee number 100-0042 (synthetic).",
    ),
    (
        "carol",
        "Quarterly printer audit",
        "Internal task. Count the printers on floor two.",
    ),
)


def seed(conn):
    """Insert the demo users and tickets. Returns {username: User}."""
    users = {}
    for username, role, password in USERS:
        users[username] = auth.create_user(conn, username, password, role)
    for owner, title, body in TICKETS:
        tickets.create_ticket(conn, users[owner], title, body)
    return users
