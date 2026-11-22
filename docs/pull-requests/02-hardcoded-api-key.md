Fixes finding F-02, hardcoded notifier API key (CWE-798). One fix, its
regression tests and its write-up. Base branch: `vulnerable-baseline`.

## Finding

`webhooks.py` holds the notifier API key as a string literal
(`NOTIFY_API_KEY`). That key is the only thing that authenticates the
callback that closes tickets, so anyone who can read the source can sign
one. Full write-up: `findings/F-02-hardcoded-api-key.md`.

## Proof of exploit

`exploits/f02_hardcoded_api_key.py`: with no account, read the key out of the
source, sign an `incident.resolved` callback and close another user's ticket.
On this branch `python demo.py` shows:

```text
F-02 vulnerable: read the key from current source, signed a webhook and closed ticket 1 with no account
F-02 fixed:      no key in current source; a webhook signed with the key from old source was refused with InvalidSignature
```

## The fix

`fixed/webhooks.py`: the key is read from the `TICKETDESK_NOTIFY_API_KEY`
environment variable on every call. A signature that is not ASCII text is
refused as `InvalidSignature` first. A callback that gets past that check and
finds no key, or one shorter than 32 characters, is refused with
`ConfigurationError`. Either way it is refused, and there is no default value
to fall back to.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-02`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`. Before this commit the `fixed`
  case was a strict expected failure. Deleting
  `pending-fixes/F-02-hardcoded-api-key` turns it into a required pass.
- `python -m pytest tests/test_f02_hardcoded_api_key.py`: no key literal in
  the fixed source, fail-closed with no key or a short key, a correctly
  signed callback still works, the leaked key is refused after rotation, a
  signature that is not ASCII text is an `InvalidSignature`.
- `python -m pytest`: the whole suite.
- `python scripts/scan_compare.py`: gitleaks `generic-api-key` reports
  `vulnerable/webhooks.py` and no longer reports `fixed/webhooks.py`.
- `python scripts/check_fix_branches.py` on `main` checks that this branch
  refuses F-02 and leaves the other five exploits working.
- Not yet run on GitHub. CI runs when this branch is pushed.

## What this does not cover

Deleting the literal does not remove it from git history or from existing
clones. The leaked key has to be rotated: a test in this PR
(`test_limit_the_leaked_key_still_works_if_nobody_rotates_it`) shows the
exploit still working against the fixed code when the deployment keeps the
old key. The key in `vulnerable/` stays on purpose, as the "before" half of
the demo. The other five planted flaws are still present on this branch by
design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. All data and keys are
synthetic.

Review status: pending. No person has reviewed this change yet.
