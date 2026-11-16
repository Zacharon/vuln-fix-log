"""Ordinary use of the app. Every test runs against both variants.

These are what show that a fix did not break the feature it touched: the
same legitimate calls must behave the same before and after.
"""

import json
import zipfile

import pytest


def test_login_with_the_right_password(either):
    user = either.variant.auth.login(either.conn, "alice", "sunshine")
    assert user is not None
    assert (user.username, user.role) == ("alice", "customer")


def test_login_with_a_wrong_password_or_unknown_user(either):
    auth = either.variant.auth
    assert auth.login(either.conn, "alice", "not-her-password") is None
    assert auth.login(either.conn, "nobody", "sunshine") is None


def test_customer_creates_and_reads_own_ticket(either):
    tickets = either.variant.tickets
    bob = either.users["bob"]
    created = tickets.create_ticket(either.conn, bob, "Monitor flickers", "Since Monday.")
    assert created.owner_id == bob.id and created.status == "open"
    assert tickets.get_ticket(either.conn, bob, created.id) == created


def test_listing_is_scoped_to_the_owner_and_agents_see_all(either):
    tickets = either.variant.tickets
    alice, carol = either.users["alice"], either.users["carol"]
    assert [t.id for t in tickets.list_tickets(either.conn, alice)] == [1, 2]
    assert [t.id for t in tickets.list_tickets(either.conn, carol)] == [1, 2, 3, 4]


def test_agent_reads_and_closes_a_customer_ticket(either):
    tickets = either.variant.tickets
    carol = either.users["carol"]
    assert tickets.get_ticket(either.conn, carol, 1).title.startswith("Laptop")
    assert tickets.close_ticket(either.conn, carol, 1).status == "closed"


def test_missing_ticket_is_not_found(either):
    with pytest.raises(either.variant.errors.NotFound):
        either.variant.tickets.get_ticket(either.conn, either.users["carol"], 999)


def test_search_finds_own_tickets_by_plain_word(either):
    search = either.variant.search.search_tickets
    alice, bob, carol = (either.users[name] for name in ("alice", "bob", "carol"))
    assert [row["id"] for row in search(either.conn, alice, "badge")] == [2]
    assert [row["id"] for row in search(either.conn, bob, "badge")] == []
    assert [row["id"] for row in search(either.conn, carol, "synthetic")] == [2, 3]
    assert search(either.conn, alice, "no such words here") == []


def test_attachment_round_trip(either):
    attachments = either.variant.attachments
    bob, storage = either.users["bob"], str(either.storage_dir)
    for name in ("report v2.final.txt", "notes..txt", ".hidden"):
        attachments.save_attachment(either.conn, bob, 3, name, b"payload", storage)
        assert attachments.read_attachment(either.conn, bob, 3, name, storage) == b"payload"
    assert attachments.list_attachments(either.conn, bob, 3, storage) == [
        ".hidden", "notes..txt", "report v2.final.txt", "screenshot.txt",
    ]


def test_missing_attachment_is_not_found(either):
    with pytest.raises(either.variant.errors.NotFound):
        either.variant.attachments.read_attachment(
            either.conn, either.users["bob"], 3, "nope.txt", str(either.storage_dir)
        )


def test_export_writes_a_zip_of_the_attachments(either):
    result = either.variant.exports.export_ticket(
        either.conn, either.users["bob"], 3, "ticket-3_export",
        str(either.storage_dir), str(either.export_dir),
    )
    assert result.archive.endswith("ticket-3_export.zip")
    with zipfile.ZipFile(result.archive) as bundle:
        # The old code also stored a "3/" directory entry. Compare files only.
        files = [name for name in bundle.namelist() if not name.endswith("/")]
        assert files == ["3/screenshot.txt"]
        assert bundle.read("3/screenshot.txt").startswith(b"bob screenshot")


def test_webhook_with_a_valid_signature_closes_the_ticket(either):
    webhooks = either.variant.webhooks
    body = json.dumps({"event": "incident.resolved", "ticket_id": 3}).encode()
    assert webhooks.handle_webhook(either.conn, body, webhooks.sign(body)) == {"closed": 3}
    assert either.ticket_status(3) == "closed"


def test_webhook_with_a_wrong_signature_is_refused(either):
    body = json.dumps({"event": "incident.resolved", "ticket_id": 3}).encode()
    with pytest.raises(either.variant.errors.InvalidSignature):
        either.variant.webhooks.handle_webhook(either.conn, body, "0" * 64)
    assert either.ticket_status(3) == "open"


def test_webhook_ignores_other_events_and_rejects_bad_bodies(either):
    webhooks, errors = either.variant.webhooks, either.variant.errors
    other = json.dumps({"event": "incident.opened", "ticket_id": 3}).encode()
    assert webhooks.handle_webhook(either.conn, other, webhooks.sign(other)) == {
        "ignored": "incident.opened"
    }
    for bad in (b"not json", b"[]", b'{"event": "incident.resolved"}'):
        with pytest.raises(errors.InvalidInput):
            webhooks.handle_webhook(either.conn, bad, webhooks.sign(bad))
    assert either.ticket_status(3) == "open"
