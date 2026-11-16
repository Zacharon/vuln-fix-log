Fixes finding F-04, passwords stored as unsalted MD5 (CWE-916). One fix, its
regression tests and its write-up. Base branch: `vulnerable-baseline`.

## Finding

`hash_password` in `auth.py` stores `md5(password)`. MD5 is fast and there is
no salt, so equal passwords give equal stored values and one precomputed
table cracks every user at once. Full write-up:
`findings/F-04-weak-password-hash.md`.

## Proof of exploit

`exploits/f04_weak_password_hash.py`: starting from a leaked users table,
hash a wordlist once, look each stored hash up, then log in with what comes
back. On this branch `python demo.py` shows:

```text
F-04 vulnerable: table lookup recovered 3 of 3 passwords and each one logs in (alice, bob, carol)
F-04 fixed:      table lookup recovered 0 of 3 passwords; stored hashes are salted scrypt
```

## The fix

`fixed/auth.py`: scrypt from the standard library with a random 16-byte salt
per password, at the OWASP minimum cost for scrypt (N=2^17, r=8, p=1).
Parameters are stored with the hash. Comparison uses `hmac.compare_digest`.
Anything that is not a current scrypt value, including an old MD5 digest, is
refused.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-04`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`. Before this commit the `fixed`
  case was a strict expected failure. Deleting
  `pending-fixes/F-04-weak-password-hash` turns it into a required pass.
- `python -m pytest tests/test_f04_weak_password_hash.py`: stored format and
  cost, same password gives different stored values, right and wrong
  passwords verify correctly, MD5 and malformed values never verify.
- `python -m pytest`: the whole suite, including login with a right and a
  wrong password against both variants.
- `python scripts/scan_compare.py`: Bandit B324 reports `vulnerable/auth.py`
  and no longer reports `fixed/auth.py`.
- `python scripts/check_fix_branches.py` on `main` checks that this branch
  refuses F-04 and leaves the other five exploits working.
- Not yet run on GitHub. CI runs when this branch is pushed.

## What this does not cover

"Refused" means the precomputed table failed. A weak password can still be
guessed against one user, only much more slowly. Password rules, rate
limiting and MFA are not part of this change. Existing MD5 hashes are not
migrated: those accounts would need a reset. Tests get slower, because every
login now does real work. The other five planted flaws are still present on
this branch by design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. No person has reviewed this
change yet. All data and keys are synthetic.

Review status: pending. No person has reviewed this change yet. The owner updates this line to `completed` after reviewing (see docs/pull-requests/README.md).
