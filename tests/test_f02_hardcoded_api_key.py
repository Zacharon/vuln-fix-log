"""F-02 regression tests: hardcoded notifier API key (CWE-798).

The exploit itself is in tests/test_exploits.py::test_exploit[F-02-fixed].
"""

import json
import os
from pathlib import Path

import pytest

from exploits import f02_hardcoded_api_key as exploit
from harness.sandbox import API_KEY_ENV, HISTORY_DIR
from harness.textio import REPO_ROOT

SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache"}
RESOLVED = json.dumps({"event": "incident.resolved", "ticket_id": 1}).encode()


def leaked_key():
    """The synthetic key, read from the one file that still contains it."""
    key = exploit.find_key_in_source(HISTORY_DIR)
    assert key, "vulnerable/ no longer contains the planted key"
    return key


def test_no_key_literal_in_the_fixed_source(fixed):
    assert exploit.find_key_in_source(fixed.variant.source_dir) is None


def test_the_planted_key_exists_in_exactly_one_file():
    """Docs, tests and reports must never repeat the key."""
    key = leaked_key().encode()
    holders = []
    for folder, subfolders, files in os.walk(REPO_ROOT):
        subfolders[:] = [name for name in subfolders if name not in SKIP_DIRS]
        for name in files:
            path = Path(folder, name)
            if key in path.read_bytes():
                holders.append(path.relative_to(REPO_ROOT).as_posix())
    assert holders == ["vulnerable/webhooks.py"]


@pytest.mark.parametrize("value", [None, "", "short-key"])
def test_fails_closed_without_a_usable_key(fixed, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(API_KEY_ENV)
    else:
        monkeypatch.setenv(API_KEY_ENV, value)
    webhooks, errors = fixed.variant.webhooks, fixed.variant.errors
    with pytest.raises(errors.ConfigurationError, match=API_KEY_ENV):
        webhooks.handle_webhook(fixed.conn, RESOLVED, "0" * 64)
    with pytest.raises(errors.ConfigurationError):
        webhooks.sign(RESOLVED)
    assert fixed.ticket_status(1) == "open"


def test_a_webhook_signed_with_the_configured_key_still_works(fixed):
    body, signature = exploit.forge_webhook(fixed.api_key)
    assert fixed.variant.webhooks.handle_webhook(fixed.conn, body, signature) == {"closed": 1}


def test_the_leaked_key_is_refused_once_the_key_is_rotated(fixed):
    body, signature = exploit.forge_webhook(leaked_key())
    with pytest.raises(fixed.variant.errors.InvalidSignature):
        fixed.variant.webhooks.handle_webhook(fixed.conn, body, signature)
    assert fixed.ticket_status(1) == "open"


def test_limit_the_leaked_key_still_works_if_nobody_rotates_it(sandbox_for):
    """What the code fix does not cover.

    Moving the key to the environment does nothing if the deployment keeps
    using the value that leaked. The exploit succeeds against fixed/ here.
    """
    unrotated = sandbox_for("fixed", api_key=leaked_key())
    result = exploit.run(unrotated)
    assert result.succeeded
    assert "old source" in result.detail


@pytest.mark.parametrize(
    "signature",
    ["café" + "0" * 60, "0" * 63 + "١", None, b"0" * 64, 64],
    ids=["non-ascii", "non-ascii-digit", "none", "bytes", "int"],
)
def test_a_signature_that_is_not_ascii_text_is_an_invalid_signature(fixed, signature):
    """Follow-up review, 2026-11-22: these raised a bare TypeError from
    hmac.compare_digest instead of InvalidSignature, a TicketdeskError."""
    with pytest.raises(fixed.variant.errors.InvalidSignature):
        fixed.variant.webhooks.handle_webhook(fixed.conn, RESOLVED, signature)
    assert fixed.ticket_status(1) == "open"
