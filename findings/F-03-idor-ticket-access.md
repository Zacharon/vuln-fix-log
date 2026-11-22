# F-03: Any user can read or close any ticket (IDOR)

| | |
|---|---|
| Weakness | CWE-639: Authorization Bypass Through User-Controlled Key (also called IDOR or broken object-level authorization) |
| Location | `vulnerable/tickets.py`, function `get_ticket` |
| Fixed in | `fixed/tickets.py`, branch `fix/03-idor-ticket-access` |
| Scanner result | No scanner flagged it. Bandit, gitleaks and Trivy all reported nothing for this file. |

## Where it is

`get_ticket(conn, user, ticket_id)` takes the logged-in user and then never
uses it:

```python
row = conn.execute(
    "SELECT id, owner_id, title, body, status FROM tickets WHERE id = ?",
    (ticket_id,),
).fetchone()
if row is None:
    raise NotFound(f"ticket {ticket_id} not found")
return _to_ticket(row)
```

The query is parameterized and correct. What is missing is the question "is
this ticket yours?". `close_ticket`, the attachment functions and the export
all load the ticket through this function, so the gap is in all of them.

## How it was found

This flaw was planted on purpose. **No scanner found it**, and that is the
expected result, not a tool failure. See the F-03 row of
`reports/scanner-comparison.md`: none, none, none.

A pattern scanner looks for dangerous calls. Here there is no dangerous call.
The code is missing a check, and whether a check is needed depends on a rule
that exists only in the product's design: customers see their own tickets,
agents see all of them. No tool can know that rule from the code.

It is found by reading the code with one question for every function that
takes an id from the caller: where is the caller compared with the record's
owner? In `list_tickets` the answer is the `WHERE owner_id = ?` clause. In
`get_ticket` there is no answer. A `user` parameter that is never read is the
visible clue. The exploit test then proves it.

## Exploit

`exploits/f03_idor.py`. Bob, an ordinary customer, counts ticket ids upwards
from 1 and calls `get_ticket` on each. Then he closes Alice's ticket 1.

Observed with `python demo.py`:

```text
F-03 vulnerable: bob read 3 tickets owned by other users by counting ids, and closing alice's ticket 1 worked
F-03 fixed:      every ticket bob does not own came back as NotFound
```

## Impact in this app

Any customer can read every other customer's tickets, including the synthetic
door code and employee number in the seed data, and can close them. Ids are
sequential integers, so there is nothing to guess. Through the same function
a customer could also read and write other users' attachments and export
them.

## The fix

One rule, in `get_ticket`, which every user-initiated action on a single ticket
goes through (the signed notifier webhook closes a ticket with no user, below):

```python
def _may_access(user, owner_id):
    return user.role == "agent" or user.id == owner_id

...
if row is None or not _may_access(user, row["owner_id"]):
    raise NotFound(f"ticket {ticket_id} not found")
```

The cause is a missing authorization decision, so the fix adds the decision
at the point where the object is loaded. Attachments, exports and
`close_ticket` did not need their own copies of the check, because each loads
the ticket through `get_ticket` before acting; `close_ticket` then runs its own
update on the id that call returned. `list_tickets` loads no single ticket and
applies the same rule in its own query: customers see their own tickets,
agents see all. A ticket that belongs to someone
else returns the same error as one that does not exist, so the reply does not
confirm which ids are in use.

Random ids (UUIDs) instead of counting integers would treat the symptom. They
make ids harder to guess, but an id that leaks once would still open the
ticket.

See the exact change with `git diff --no-index vulnerable/tickets.py fixed/tickets.py`.

## What the fix does not cover

- It relies on every user-initiated action on a single ticket going through `get_ticket`. New code that queries
  the tickets table directly would bypass it. No test here can prove that
  never happens. Code review and a rule such as "handlers never write SQL"
  are the control.
- The webhook closes tickets with no user at all, on purpose. Its
  authentication is the signed key (see F-02).
- `user.role` is trusted as loaded from the database at login. There is no
  session layer in this app, so session fixation, token expiry and role
  changes during a session are not modelled.
- Timing: the reply for "not yours" and "does not exist" is the same error,
  but the two paths were not measured for timing differences.

## Regression test

- `tests/test_exploits.py::test_exploit[F-03-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-03-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f03_idor_ticket_access.py` checks reading and closing another
  customer's ticket, that owners and agents keep their access, that a foreign
  ticket and a missing ticket give the same error, and that attachments and
  exports are covered by the same rule.
