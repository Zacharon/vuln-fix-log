"""Signed callbacks from the status-page notifier.

When an incident is resolved the notifier calls back, and the linked ticket
is closed. The callback carries no user session. The only thing that
authenticates it is an HMAC made with the notifier API key.
"""

import hashlib
import hmac
import json

from .errors import InvalidInput, InvalidSignature

# F-02: the key is a literal in source control. Everyone who can read the
# repository, or any copy of its history, can sign callbacks.
# Synthetic value. It was generated for this demo and unlocks nothing.
NOTIFY_API_KEY = "tdk_synthetic_ArESlqSozLaMUivUdGKlS6Q9fAkIonhM"


def _api_key():
    return NOTIFY_API_KEY.encode("utf-8")


def sign(body):
    """Return the hex HMAC-SHA256 the notifier sends with ``body``."""
    return hmac.new(_api_key(), body, hashlib.sha256).hexdigest()


def handle_webhook(conn, body, signature):
    if not hmac.compare_digest(sign(body), signature):
        raise InvalidSignature("webhook signature does not match")
    try:
        event = json.loads(body)
        kind = event["event"]
    except (ValueError, KeyError, TypeError):
        raise InvalidInput("webhook body is not a notifier event") from None
    if kind != "incident.resolved":
        return {"ignored": kind}
    try:
        ticket_id = int(event["ticket_id"])
    except (KeyError, TypeError, ValueError):
        raise InvalidInput("incident.resolved needs an integer ticket_id") from None
    conn.execute("UPDATE tickets SET status = 'closed' WHERE id = ?", (ticket_id,))
    conn.commit()
    return {"closed": ticket_id}
