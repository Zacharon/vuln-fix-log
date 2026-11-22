"""Signed callbacks from the status-page notifier.

When an incident is resolved the notifier calls back, and the linked ticket
is closed. The callback carries no user session. The only thing that
authenticates it is an HMAC made with the notifier API key.
"""

import hashlib
import hmac
import json
import os

from .errors import ConfigurationError, InvalidInput, InvalidSignature

# F-02 fix: the key is deployment configuration, read from the environment
# on every call. No key is stored in this repository.
API_KEY_ENV = "TICKETDESK_NOTIFY_API_KEY"
_MIN_KEY_LENGTH = 32


def _api_key():
    # Fail closed: with no key, or one too short to be a real key, refuse
    # every webhook instead of falling back to a default.
    key = os.environ.get(API_KEY_ENV, "")
    if len(key) < _MIN_KEY_LENGTH:
        raise ConfigurationError(
            f"{API_KEY_ENV} is not set or is shorter than {_MIN_KEY_LENGTH} "
            "characters; refusing to verify webhooks"
        )
    return key.encode("utf-8")


def sign(body):
    """Return the hex HMAC-SHA256 the notifier sends with ``body``."""
    return hmac.new(_api_key(), body, hashlib.sha256).hexdigest()


def handle_webhook(conn, body, signature):
    # A signature is hex text. Anything else (bytes, None, non-ASCII) is a bad
    # signature, refused like any other, not a TypeError from compare_digest.
    if not isinstance(signature, str) or not signature.isascii():
        raise InvalidSignature("webhook signature must be ASCII hex text")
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
