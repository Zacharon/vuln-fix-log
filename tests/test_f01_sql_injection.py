"""F-01 regression tests: SQL injection in ticket search (CWE-89).

The exploit itself is in tests/test_exploits.py::test_exploit[F-01-fixed].
These tests pin down the fix and show legitimate searches still work.
"""

import ast
import sqlite3

import pytest

from exploits import f01_sql_injection


def test_union_payload_returns_no_rows(fixed):
    rows = fixed.variant.search.search_tickets(
        fixed.conn, fixed.users["bob"], f01_sql_injection.PAYLOAD
    )
    assert rows == []


@pytest.mark.parametrize(
    "payload",
    ["' OR '1'='1", "%' OR 1=1 --", "') OR 1=1 --", "'; DROP TABLE tickets; --"],
)
def test_injection_strings_are_searched_for_as_text(fixed, payload):
    search = fixed.variant.search.search_tickets
    assert search(fixed.conn, fixed.users["bob"], payload) == []
    assert fixed.conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] == 4


def test_a_term_with_an_apostrophe_now_works(fixed):
    rows = fixed.variant.search.search_tickets(fixed.conn, fixed.users["alice"], "won't")
    assert [row["title"] for row in rows] == ["Laptop won't boot after update"]


def test_the_same_apostrophe_broke_the_old_code(vulnerable):
    """The symptom a user would have reported before anyone saw an attack."""
    with pytest.raises(sqlite3.OperationalError):
        vulnerable.variant.search.search_tickets(
            vulnerable.conn, vulnerable.users["alice"], "won't"
        )


def test_like_wildcards_stay_inside_the_callers_own_tickets(fixed):
    """Known limit: % still matches anything, but only among your own rows."""
    rows = fixed.variant.search.search_tickets(fixed.conn, fixed.users["bob"], "%")
    assert [row["id"] for row in rows] == [3]


def test_every_query_in_search_is_a_constant_string(fixed):
    """The SQL text must be a plain literal: no f-string, format or +."""
    source = (fixed.variant.source_dir / "search.py").read_text(encoding="utf-8")
    queries = [
        node.args[0]
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "execute"
    ]
    assert len(queries) == 2
    for query in queries:
        assert isinstance(query, ast.Constant) and isinstance(query.value, str)
        assert "?" in query.value
