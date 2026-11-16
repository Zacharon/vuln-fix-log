"""F-03 regression tests: any user could read or close any ticket (CWE-639).

The exploit itself is in tests/test_exploits.py::test_exploit[F-03-fixed].
"""

import pytest


def test_customer_cannot_read_another_customers_ticket(fixed):
    with pytest.raises(fixed.variant.errors.NotFound):
        fixed.variant.tickets.get_ticket(fixed.conn, fixed.users["bob"], 2)


def test_customer_cannot_close_another_customers_ticket(fixed):
    with pytest.raises(fixed.variant.errors.NotFound):
        fixed.variant.tickets.close_ticket(fixed.conn, fixed.users["bob"], 1)
    assert fixed.ticket_status(1) == "open"


def test_someone_elses_ticket_looks_the_same_as_a_missing_one(fixed):
    """The reply must not tell an attacker which ids exist."""
    tickets, errors = fixed.variant.tickets, fixed.variant.errors
    with pytest.raises(errors.NotFound) as foreign:
        tickets.get_ticket(fixed.conn, fixed.users["bob"], 1)
    with pytest.raises(errors.NotFound) as missing:
        tickets.get_ticket(fixed.conn, fixed.users["bob"], 999)
    assert type(foreign.value) is type(missing.value)
    assert str(foreign.value).replace("1", "N") == str(missing.value).replace("999", "N")


def test_owner_and_agent_keep_their_access(fixed):
    tickets = fixed.variant.tickets
    assert tickets.get_ticket(fixed.conn, fixed.users["alice"], 2).title == "Door badge replacement"
    assert tickets.get_ticket(fixed.conn, fixed.users["carol"], 2).owner_id == fixed.users["alice"].id
    assert tickets.close_ticket(fixed.conn, fixed.users["alice"], 2).status == "closed"


def test_the_rule_also_covers_attachments_and_exports(fixed):
    """They load the ticket through get_ticket, so one check covers them."""
    app, bob = fixed.variant, fixed.users["bob"]
    storage, exports = str(fixed.storage_dir), str(fixed.export_dir)
    with pytest.raises(app.errors.NotFound):
        app.attachments.read_attachment(fixed.conn, bob, 1, "boot-log.txt", storage)
    with pytest.raises(app.errors.NotFound):
        app.attachments.list_attachments(fixed.conn, bob, 1, storage)
    with pytest.raises(app.errors.NotFound):
        app.attachments.save_attachment(fixed.conn, bob, 1, "x.txt", b"x", storage)
    with pytest.raises(app.errors.NotFound):
        app.exports.export_ticket(fixed.conn, bob, 1, "grab", storage, exports)
    assert not list(fixed.export_dir.iterdir())
