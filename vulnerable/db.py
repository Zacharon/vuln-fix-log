"""SQLite connection, schema and the user record."""

import sqlite3
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('customer', 'agent'))
);
CREATE TABLE IF NOT EXISTS tickets (
    id       INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users (id),
    title    TEXT NOT NULL,
    body     TEXT NOT NULL,
    status   TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed'))
);
"""


@dataclass(frozen=True)
class User:
    """The logged-in caller. Handlers receive this from auth.login."""

    id: int
    username: str
    role: str


def connect(path=":memory:"):
    """Open a database and return a connection with name-based row access."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_schema(conn):
    conn.executescript(SCHEMA)
    conn.commit()
