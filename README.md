# vuln-fix-log (vulnerable baseline)

A small Python and SQLite helpdesk app with six security flaws planted in it.
This is the state **before any fix**. The finished repository, with the
fixes, the findings table, the reports and the full README, is on `main`.

> **Warning: this code is unsafe on purpose.** `vulnerable/` contains working
> SQL injection, command injection, path traversal, an authorization bypass,
> a weak password hash and a hardcoded key. On this branch `fixed/` is still
> an exact copy of it. Do not deploy either, do not expose them to a network
> and do not copy code from them. Nothing here starts a server.

The code was written by an AI agent (Claude) under the owner's direction. All
data and keys are synthetic. Not yet run on GitHub.

## What this branch is for

It is the base for six pull requests, one per flaw. Each fix branch
(`fix/01-sql-injection` to `fix/06-command-injection`) adds one commit here:
the fix in one module of `fixed/`, its regression tests, its write-up and its
pull request text.

`pending-fixes/` holds one marker file per flaw that is not fixed yet. A fix
branch deletes its own marker. While a marker exists, the test that runs that
exploit against `fixed/` is a strict expected failure, so it flips to a
required pass in the same commit as the fix, and a marker left on a fixed
flaw fails the suite. One more marker, `reports-not-generated`, is deleted on
`main` by the commit that adds the generated reports. Until then the scripts
do not write or compare reports, so no fix branch touches a shared generated
file and the six branches merge without conflicts.

## Run it

```bash
python demo.py        # every exploit, against vulnerable/ and fixed/
python -m pytest      # needs: pip install --require-hashes -r requirements-dev.txt
```

On this branch every exploit succeeds against both variants, and `demo.py`
exits 0 because that is what the markers say to expect.
