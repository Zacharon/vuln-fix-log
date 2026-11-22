# F-02: Hardcoded notifier API key

| | |
|---|---|
| Weakness | CWE-798: Use of Hard-coded Credentials |
| Location | `vulnerable/webhooks.py`, module constant `NOTIFY_API_KEY` |
| Fixed in | `fixed/webhooks.py`, branch `fix/02-hardcoded-api-key` |
| Scanner result | gitleaks `generic-api-key` flagged it. Bandit and Trivy did not. |

## Where it is

The status-page notifier calls back when an incident is resolved, and the app
closes the linked ticket. The callback has no user session. An HMAC made with
a shared API key is the only thing that authenticates it, and that key is a
string literal in the module:

```python
NOTIFY_API_KEY = "tdk_synthetic_..."   # full value only in vulnerable/webhooks.py
```

The key is synthetic. It was generated for this demo and unlocks nothing
outside this repository. It is deliberately not repeated in this write-up, in
the tests or in the reports
(`tests/test_f02_hardcoded_api_key.py::test_the_planted_key_exists_in_exactly_one_file`).

## How it was found

This flaw was planted on purpose. gitleaks finds it. Real output of
`gitleaks dir vulnerable --no-banner --redact -v --no-color`:

```text
Finding:     NOTIFY_API_KEY = "REDACTED"
Secret:      REDACTED
RuleID:      generic-api-key
Entropy:     4.838567
File:        vulnerable/webhooks.py
Line:        17
Fingerprint: vulnerable/webhooks.py:generic-api-key:17
```

What the other two scanners did, as observed:

- **Bandit reported nothing here.** Its hardcoded-password checks look at
  names such as `password`, `secret` and `token`. `NOTIFY_API_KEY` is none of
  those.
- **Trivy's secret scanner reported nothing.** Its built-in rules match the
  formats of known providers. A key with a made-up prefix matches none. The
  scanner comparison shows Trivy does fire on a provider-shaped token, so
  this is a miss and not a broken tool.

One more observation from building this. The first key tried was
`tdk_fake_...`, and gitleaks ignored it. The same happened with `example`,
`demo` and `notreal` in the value, while `test` and `synthetic` were flagged.
A real key that someone labels "fake" would get past the default rule the
same way.

## Exploit

`exploits/f02_hardcoded_api_key.py`. The attacker needs no account, only read
access to the source:

1. Search the package for a `..._KEY = "..."` literal.
2. Build `{"event": "incident.resolved", "ticket_id": 1}` and sign it with
   HMAC-SHA256 using that key.
3. Send it to `handle_webhook`. Alice's ticket is closed.

Observed with `python demo.py`:

```text
F-02 vulnerable: read the key from current source, signed a webhook and closed ticket 1 with no account
F-02 fixed:      no key in current source; a webhook signed with the key from old source was refused with InvalidSignature
```

## Impact in this app

Anyone who can read the repository can close any ticket without logging in.
That includes everyone with a clone, a fork, a CI log that prints the file,
or a backup. The key is also the same in every environment, so a leak from a
test machine works against production.

## The fix

The key is read from the environment on every call, and the app refuses to
verify anything without one:

```python
API_KEY_ENV = "TICKETDESK_NOTIFY_API_KEY"

def _api_key():
    key = os.environ.get(API_KEY_ENV, "")
    if len(key) < _MIN_KEY_LENGTH:
        raise ConfigurationError(...)
    return key.encode("utf-8")
```

The cause is that a credential was treated as code. Code is copied, reviewed,
forked and kept forever. Moving the key to deployment configuration separates
the two. Failing closed matters as much as the move: a fallback such as
`os.environ.get(NAME, "dev-key")` would bring a hardcoded key straight back.

A signature that is not ASCII text (bytes, `None`, a non-ASCII character) is
refused as `InvalidSignature` before the comparison. Without that check
`hmac.compare_digest` raised a bare `TypeError`, which still refused the
callback but not as one of the app's own errors (found in a review on
2026-11-22).

See the exact change with `git diff --no-index vulnerable/webhooks.py fixed/webhooks.py`.

## What the fix does not cover

- **Removing a secret from the current code does not remove it from
  history.** The old key is still in every earlier commit and every existing
  clone. In this repository `vulnerable/` plays the part of that history, and
  the exploit reads the key from there when the current source has none.
- **So a leaked key must be rotated.** The code change alone does nothing if
  the deployment keeps using the leaked value.
  `test_limit_the_leaked_key_still_works_if_nobody_rotates_it` runs the
  exploit against `fixed/` configured with the old key, and it succeeds.
  `test_the_leaked_key_is_refused_once_the_key_is_rotated` shows the other
  case.
- An environment variable is readable by the process, its children and
  anyone who can inspect it. A secrets manager with short-lived keys is the
  stronger design. Not built here.
- The length check rejects an empty or very short key. It does not measure
  randomness.
- There is no replay protection. A captured, correctly signed callback can be
  sent again. A timestamp in the signed body would address that.

## Regression test

- `tests/test_exploits.py::test_exploit[F-02-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-02-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f02_hardcoded_api_key.py` checks that the fixed source holds no
  key literal, that the app fails closed with no key or a short one, that a
  correctly signed callback still works, the two rotation cases above, and
  that a signature which is not ASCII text is an `InvalidSignature`.
