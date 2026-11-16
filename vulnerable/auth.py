"""Accounts and login."""

import hashlib

from .db import User


def hash_password(password):
    # F-04: one round of unsalted MD5. Fast to compute and identical for
    # identical passwords, so a leaked table falls to a precomputed lookup.
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_password(password, stored):
    return hash_password(password) == stored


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
