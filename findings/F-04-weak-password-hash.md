# F-04: Passwords stored as unsalted MD5

| | |
|---|---|
| Weakness | CWE-916: Use of Password Hash With Insufficient Computational Effort (related: CWE-759, a one-way hash without a salt) |
| Location | `vulnerable/auth.py`, function `hash_password` |
| Fixed in | `fixed/auth.py`, branch `fix/04-weak-password-hash` |
| Scanner result | Bandit B324 flagged it (high severity, high confidence). gitleaks and Trivy do not look for this. |

## Where it is

```python
def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()
```

Two separate problems in one line. MD5 is built to be fast, so guessing is
cheap. And there is no salt, so the same password always gives
the same stored value, for every user and in every app that makes the same
mistake.

## How it was found

This flaw was planted on purpose. Bandit finds it. Real output of
`python -m bandit -r vulnerable -f txt -q`:

```text
>> Issue: [B324:hashlib] Use of weak MD5 hash for security. Consider usedforsecurity=False
   Severity: High   Confidence: High
   CWE: CWE-327 (https://cwe.mitre.org/data/definitions/327.html)
   More Info: https://bandit.readthedocs.io/en/1.9.4/plugins/b324_hashlib.html
   Location: vulnerable\auth.py:11:11
10	    # identical passwords, so a leaked table falls to a precomputed lookup.
11	    return hashlib.md5(password.encode("utf-8")).hexdigest()
12	
```

Two things to read carefully in that output.

Bandit labels it CWE-327 (broken or risky cryptographic algorithm). That is
the general class. CWE-916 is the specific weakness for password storage and
sits under it in the CWE hierarchy (916 is a child of 328, which is a child
of 327).

Bandit's advice, `usedforsecurity=False`, would be the wrong fix here. That
flag is for MD5 used as a checksum. Adding it would silence the scanner and
leave the passwords exactly as weak. Swapping MD5 for SHA-256 would also
silence it and would also be wrong: still fast, still unsalted. The scanner
sees the function name. It does not know the value is a password.

## Exploit

`exploits/f04_weak_password_hash.py`. The attacker starts with a leaked users
table. F-01 is one way to get it. A stolen backup is another.

1. Hash a wordlist with MD5 once, giving a lookup table from hash to
   password.
2. Look up each leaked hash in the table.
3. Log in with each recovered password to confirm it.

Observed with `python demo.py`:

```text
F-04 vulnerable: table lookup recovered 3 of 3 passwords and each one logs in (alice, bob, carol)
F-04 fixed:      table lookup recovered 0 of 3 passwords; stored hashes are salted scrypt
```

The demo wordlist has ten entries. A real one is far larger, and the table
is built once and reused against every leak.

## Impact in this app

A leak of the users table is a leak of the passwords, for every user whose
password is in any wordlist. Because people reuse passwords, the damage
reaches accounts outside this app.

## The fix

scrypt with a random 16-byte salt per password, at the minimum cost the OWASP
Password Storage Cheat Sheet gives for scrypt (N=2^17, r=8, p=1):

```python
def hash_password(password):
    salt = secrets.token_bytes(_SALT_BYTES)
    key = _derive(password, salt)   # hashlib.scrypt, n=2**17, r=8, p=1
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(key)}"
```

This addresses both causes. The salt makes every stored value unique, so one
table no longer works against many users. The cost makes each guess take real
memory (about 128 MiB) and CPU time, so guessing per user is slow too. The
comparison uses `hmac.compare_digest`, and the parameters are stored with the
hash so a stored value says how it was made.

scrypt was chosen because it is in the Python standard library. OWASP's first
choice is Argon2id, which needs a third-party package.

See the exact change with `git diff --no-index vulnerable/auth.py fixed/auth.py`.

## What the fix does not cover

- **A weak password is still weak.** "refused" above means the precomputed
  table failed. An attacker who targets one user can still try `sunshine`
  against that user's salt, and will get in after a few slow guesses. The fix
  raises the cost per guess. It does not make bad passwords good. A minimum
  length, a breached-password check, login rate limiting and MFA are the
  controls for that. None are built here.
- **Existing MD5 hashes are not migrated.** `verify_password` refuses
  anything that is not a current scrypt value
  (`test_old_md5_hashes_are_refused_not_upgraded_silently`), so those users
  would need a password reset. A real rollout would re-hash at next login or
  force the reset. This demo re-seeds its database instead.
- Only the exact current cost is accepted. Raising the cost later needs a
  re-hash-on-login path that does not exist yet.
- Login returns early for an unknown username, so response time reveals
  whether a username exists.
- A password check that reaches scrypt with the current parameters costs
  about 128 MiB for a moment. A login for an unknown username returns before
  any hashing (the bullet above), and so does a stored hash in an old or
  malformed format, so the cost falls on attempts against real usernames with
  current hashes. Unthrottled attempts could still
  be used to exhaust memory. Rate limiting covers that too.

## Regression test

- `tests/test_exploits.py::test_exploit[F-04-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-04-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f04_weak_password_hash.py` checks the stored format and cost,
  that the same password gives different stored values, that right and wrong
  passwords verify correctly, and that MD5, malformed and weaker-cost values
  never verify.
