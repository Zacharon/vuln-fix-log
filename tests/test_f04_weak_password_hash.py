"""F-04 regression tests: passwords stored as unsalted MD5 (CWE-916).

The exploit itself is in tests/test_exploits.py::test_exploit[F-04-fixed].
Each scrypt call is slow on purpose, so these tests make few of them.
"""

import hashlib

import pytest


def test_hash_is_salted_scrypt_at_the_documented_cost(fixed):
    auth = fixed.variant.auth
    first = auth.hash_password("sunshine")
    second = auth.hash_password("sunshine")
    assert first.startswith("scrypt$131072$8$1$")
    assert first != second, "same password must not give the same stored value"
    assert auth.verify_password("sunshine", first)
    assert not auth.verify_password("sunshine1", first)


def test_stored_hashes_differ_between_users_and_are_not_md5(fixed):
    rows = fixed.conn.execute("SELECT password_hash FROM users").fetchall()
    stored = [row["password_hash"] for row in rows]
    assert len(set(stored)) == len(stored) == 3
    assert all(value.startswith("scrypt$") for value in stored)


def test_old_md5_hashes_are_refused_not_upgraded_silently(fixed):
    legacy = hashlib.md5(b"sunshine").hexdigest()
    assert not fixed.variant.auth.verify_password("sunshine", legacy)


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "scrypt",
        "plain$sunshine",
        "scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAA",  # weaker cost
        "scrypt$131072$8$1$not base64!$AAAA",
        "scrypt$131072$8$1$AAAA",
    ],
)
def test_malformed_or_weaker_stored_values_never_verify(fixed, stored):
    assert not fixed.variant.auth.verify_password("sunshine", stored)


def test_the_old_code_gave_equal_hashes_for_equal_passwords(vulnerable):
    """Why one precomputed table cracked every user at once."""
    auth = vulnerable.variant.auth
    assert auth.hash_password("sunshine") == auth.hash_password("sunshine")
    assert auth.hash_password("sunshine") == hashlib.md5(b"sunshine").hexdigest()
