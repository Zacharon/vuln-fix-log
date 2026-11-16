Fixes finding F-03, any user can read or close any ticket (CWE-639, IDOR).
One fix, its regression tests and its write-up. Base branch:
`vulnerable-baseline`.

## Finding

`get_ticket` in `tickets.py` loads a ticket by id and never checks that it
belongs to the caller. Closing tickets, attachments and exports all load the
ticket through this function, so they share the gap. No scanner reports this:
there is no dangerous call, only a missing check. Full write-up:
`findings/F-03-idor-ticket-access.md`.

## Proof of exploit

`exploits/f03_idor.py`: a customer counts ticket ids upwards, reads every
ticket and closes one that is not theirs. On this branch `python demo.py`
shows:

```text
F-03 vulnerable: bob read 3 tickets owned by other users by counting ids, and closing alice's ticket 1 worked
F-03 fixed:      every ticket bob does not own came back as NotFound
```

## The fix

`fixed/tickets.py`: `get_ticket` now requires the caller to own the ticket or
to be an agent. The check sits in the one function every caller goes through,
so attachments, exports and closing are covered by the same line. A ticket
that belongs to someone else returns the same `NotFound` as a missing one.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-03`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`. Before this commit the `fixed`
  case was a strict expected failure. Deleting
  `pending-fixes/F-03-idor-ticket-access` turns it into a required pass.
- `python -m pytest tests/test_f03_idor_ticket_access.py`: read and close are
  refused, owner and agent keep access, the error does not reveal which ids
  exist, attachments and exports are covered.
- `python -m pytest`: the whole suite, including the functional tests that
  show owners and agents can still do everything they could before.
- `python scripts/scan_compare.py`: no scanner reported this flaw before the
  fix and none reports anything after. The tests are the only evidence here.
- `python scripts/check_fix_branches.py` on `main` checks that this branch
  refuses F-03 and leaves the other five exploits working.
- Not yet run on GitHub. CI runs when this branch is pushed.

## What this does not cover

The fix depends on every caller loading tickets through `get_ticket`. New
code that queries the table directly would bypass it. The path traversal in
attachment names (F-05) still reaches other users' files on this branch,
because it passes the ownership check. That is a separate fix. The other
planted flaws are still present on this branch by design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. No person has reviewed this
change yet. All data and keys are synthetic.

Review status: pending. No person has reviewed this change yet. The owner updates this line to `completed` after reviewing (see docs/pull-requests/README.md).
