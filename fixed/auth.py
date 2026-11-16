"""Accounts and login."""

import base64
import hashlib
import hmac
import secrets

from .db import User

# F-04 fix: scrypt, a memory-hard password hash, with a random salt per
# password. Cost follows the OWASP Password Storage Cheat Sheet minimum for
# scrypt: N=2^17, r=8, p=1. One guess costs about 128 MiB and real CPU time.
_SCRYPT_N = 2**17
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 2**28
_SALT_BYTES = 16
_KEY_BYTES = 32


def _derive(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_KEY_BYTES,
    )


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def hash_password(password):
    """Return ``scrypt$N$r$p$salt$key`` with a fresh random salt."""
    salt = secrets.token_bytes(_SALT_BYTES)
    key = _derive(password, salt)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(key)}"


def verify_password(password, stored):
    """True only for a hash this module produced with the current cost.

    Anything else, including an old MD5 hex digest, is refused. Those
    accounts need a password reset.
    """
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    if parts[1:4] != [str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P)]:
        return False
    try:
        salt = base64.b64decode(parts[4], validate=True)
        expected = base64.b64decode(parts[5], validate=True)
    except ValueError:
        return False
    return hmac.compare_digest(_derive(password, salt), expected)


def create_user(conn, username, password, role="customer"):
    cursor = conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        (username, hash_password(password), role),
    )
    conn.commit()
    return User(id=cursor.lastrowid, username=username, role=role)


def login(conn, username, password):
    """Return the User on a correct password, otherwise None."""
    row = conn.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        return None
    return User(id=row["id"], username=row["username"], role=row["role"])
