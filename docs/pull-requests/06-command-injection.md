Fixes finding F-06, OS command injection in ticket export (CWE-78). One fix,
its regression tests and its write-up. Base branch: `vulnerable-baseline`.

## Finding

`export_ticket` in `exports.py` builds a command line that contains the
caller's export label and runs it with `shell=True`. Shell syntax in the
label runs as commands on the host. Full write-up:
`findings/F-06-command-injection.md`.

## Proof of exploit

`exploits/f06_command_injection.py`: a customer exports their own ticket with
a label that contains `& echo injected > <marker file> &`. The marker file
appears, which proves a command ran. The only command injected is `echo`. On
this branch `python demo.py` shows:

```text
F-06 vulnerable: the export label ran an injected echo command on the host
F-06 fixed:      label refused with InvalidInput; no injected command ran
```

## The fix

`fixed/exports.py`: no shell and no child process. The archive is written
in-process with the `zipfile` module, so there is no command interpreter left
to inject into. The label must match `[A-Za-z0-9_-]{1,64}` and may not be a
Windows reserved device name, because it becomes a file name. Only files that
really sit in the ticket's folder are archived, from the path that was
checked. Anything left out comes back in `ExportResult.skipped` with a
reason, and the log names it.

Link policy: a symlinked ticket folder is refused. An entry that is a symlink
to a file in the same folder is exported with that file's bytes. An entry
that resolves anywhere else, or is not a regular file, is skipped and
reported. A hard link is not detected (see below).

History: the first version removed the shell only. A cross-vendor review
(GPT-6.1) caught device-name labels and file symlinks being followed out of
the folder. A second round caught that skipped entries were silent and that
the original entry was opened after the resolved one was checked. Each round
is a separate commit on this branch.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-06`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`.
- `python -m pytest tests/test_f06_command_injection.py`: shell payloads and
  unsafe labels, including device names in any case; regression tests for an
  escaping symlink (skipped and reported), a symlinked ticket folder and a
  directory entry; guards for the link policy and the import list; and the
  hard-link limit.
- `python -m pytest`: the whole suite, including the functional test that
  exports a ticket on both variants and reads the zip back.
- `python scripts/scan_compare.py`: Bandit B602 and B404 report
  `vulnerable/exports.py` and no longer report `fixed/exports.py`.
- `python scripts/check_fix_branches.py` on `main` checks each commit on this
  branch on its own, that the branch refuses F-06, and that the other five
  exploits still work.
- Not yet run on GitHub. CI runs when this branch is pushed. The exploit was
  written to work in both `cmd.exe` and `sh`.

## What this does not cover

Hard links are exported. There is a short race between checking an entry and
opening it. The new archive has no directory entry, so it is not
byte-identical to the old one; the files inside are the same. Exports with
the same label overwrite each other. No size limit. The other five planted
flaws are still present on this branch by design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. All data and keys are
synthetic.

Review status: pending. No person has reviewed this change yet.
