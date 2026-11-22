# F-01: SQL injection in ticket search

| | |
|---|---|
| Weakness | CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL injection) |
| Location | `vulnerable/search.py`, function `search_tickets` |
| Fixed in | `fixed/search.py`, branch `fix/01-sql-injection` |
| Scanner result | Bandit B608 flagged it (medium severity, low confidence). gitleaks and Trivy do not look for this. |

## Where it is

`search_tickets(conn, user, term)` builds its query with an f-string:

```python
query = (
    "SELECT id, title, body, status FROM tickets "
    f"WHERE owner_id = {user.id} "
    f"AND (title LIKE '%{term}%' OR body LIKE '%{term}%') ORDER BY id"
)
rows = conn.execute(query)
```

`term` is whatever the caller typed in the search box. It lands inside a
quoted SQL string, so a `'` in it ends that string and everything after it is
parsed as SQL.

## How it was found

This flaw was planted on purpose. Two things point at it without knowing that.

A user-visible symptom: searching for `won't` raises `sqlite3.OperationalError`.
A search box that breaks on an apostrophe is the classic first sign.
`tests/test_f01_sql_injection.py::test_the_same_apostrophe_broke_the_old_code`
records it.

Bandit reports both branches of the function. Real output of
`python -m bandit -r vulnerable -f txt -q` (first of the two findings):

```text
>> Issue: [B608:hardcoded_sql_expressions] Possible SQL injection vector through string-based query construction.
   Severity: Medium   Confidence: Low
   CWE: CWE-89 (https://cwe.mitre.org/data/definitions/89.html)
   More Info: https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html
   Location: vulnerable\search.py:13:12
12	        query = (
13	            "SELECT id, title, body, status FROM tickets "
14	            f"WHERE (title LIKE '%{term}%' OR body LIKE '%{term}%') ORDER BY id"
15	        )
```

Note the confidence: low. B608 matches any string that looks like SQL and is
built from parts. It cannot tell whether the part is user input. It would
flag a query built from a constant just the same, so the finding still has to
be read and confirmed. The exploit below is the confirmation.

## Exploit

`exploits/f01_sql_injection.py`. Bob, an ordinary customer, searches for:

```text
') UNION SELECT id, username, password_hash, role FROM users --
```

The `')` closes the string and the bracket. `UNION SELECT` appends the users
table, shaped to match the four ticket columns. `--` comments out the rest.
The search results now contain every user's password hash.

Observed with `python demo.py`:

```text
F-01 vulnerable: search returned the password hashes of 3 users (alice, bob, carol)
F-01 fixed:      payload was matched as plain text; search returned 0 rows
```

## Impact in this app

Any logged-in customer can read any table: every ticket of every user, and
the users table with its password hashes. Combined with F-04 (unsalted MD5)
those hashes become passwords. SQLite's `execute` runs one statement, so this
exploit reads data. It does not show data being changed.

## The fix

The query text is now a constant and the term is passed as a bound parameter.
This is the customer's query; an agent's search covers every ticket by design
and binds the same term the same way, with no owner filter:

```python
pattern = f"%{term}%"
rows = conn.execute(
    "SELECT id, title, body, status FROM tickets "
    "WHERE owner_id = ? "
    "AND (title LIKE ? OR body LIKE ?) ORDER BY id",
    (user.id, pattern, pattern),
)
```

This addresses the cause, not the symptom. The cause is that data and code
travelled in one string, so the database had to guess where one ended. With a
bound parameter the SQL is parsed before the value is attached, and the value
can never become syntax. Escaping quotes or blocking words such as `UNION`
would treat the symptom and would fail on the next encoding trick.

See the exact change with `git diff --no-index vulnerable/search.py fixed/search.py`.

## What the fix does not cover

- `%` and `_` in the term are still LIKE wildcards. A customer searching for
  `%` gets all of their own tickets: the owner filter is a separate bound
  parameter, so this cannot reach other users' rows
  (`test_like_wildcards_stay_inside_the_callers_own_tickets`). An agent's
  search already covers every ticket, so for an agent the wildcards widen
  nothing they could not already see.
- It fixes this one query. Any other query built by string formatting would
  need the same change. In this app every other query already used
  parameters. Bandit B608 in CI is the control that watches for a new one.
- It does not limit what the database account can do. A real deployment would
  also give the app a least-privilege database user.

## Regression test

- `tests/test_exploits.py::test_exploit[F-01-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-01-vulnerable]`
  runs the same exploit against the old code and requires it to succeed.
- `tests/test_f01_sql_injection.py` checks more payloads, that an apostrophe
  search now works, and that every query in the module is a constant string.
