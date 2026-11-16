Fixes finding F-01, SQL injection in ticket search (CWE-89). One fix, its
regression tests and its write-up. Base branch: `vulnerable-baseline`.

## Finding

`search_tickets` in `search.py` formats the search term into the SQL text
with an f-string. A `'` in the term ends the SQL string and the rest of the
term runs as SQL. Full write-up: `findings/F-01-sql-injection.md`.

## Proof of exploit

`exploits/f01_sql_injection.py`: a customer searches for

```text
') UNION SELECT id, username, password_hash, role FROM users --
```

and the results contain every user's password hash. On this branch
`python demo.py` shows the exploit working against `vulnerable/` and refused
by `fixed/`:

```text
F-01 vulnerable: search returned the password hashes of 3 users (alice, bob, carol)
F-01 fixed:      payload was matched as plain text; search returned 0 rows
```

## The fix

`fixed/search.py`: the query text is a constant and the term is a bound
parameter (`LIKE ?`). The value is attached after the SQL is parsed, so it
cannot become syntax. No escaping and no word filter.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-01`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`. Before this commit the `fixed`
  case was a strict expected failure. Deleting `pending-fixes/F-01-sql-injection`
  turns it into a required pass.
- `python -m pytest tests/test_f01_sql_injection.py`: more payloads, an
  apostrophe search that now works, every query a constant string.
- `python -m pytest`: the whole suite, including the functional tests that
  run the same legitimate searches against both variants.
- `python scripts/scan_compare.py`: Bandit B608 reports `vulnerable/search.py`
  and no longer reports `fixed/search.py`.
- `python scripts/check_fix_branches.py` on `main` checks that this branch
  refuses F-01 and leaves the other five exploits working, so it fixes one
  flaw and only one.
- Not yet run on GitHub. CI runs when this branch is pushed.

## What this does not cover

LIKE wildcards in the term still work, inside the caller's own tickets only.
Other queries are not touched (they already used parameters). The other five
planted flaws are still present on this branch by design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. No person has reviewed this
change yet. All data and keys are synthetic.

Review status: pending. No person has reviewed this change yet. The owner updates this line to `completed` after reviewing (see docs/pull-requests/README.md).
