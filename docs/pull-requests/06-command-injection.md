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
to inject into. The label is limited to `[A-Za-z0-9_-]{1,64}` and may not be a
Windows reserved device name, because it becomes a file name.

A cross-vendor review (GPT-6.1) caught two gaps in the first version, now
closed: the label allow-list accepted device names such as `NUL`, and the
export followed file symlinks out of the ticket folder. The export now
confines the ticket folder and skips any entry whose resolved path leaves it.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-06`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`. Before this commit the `fixed`
  case was a strict expected failure. Deleting
  `pending-fixes/F-06-command-injection` turns it into a required pass.
- `python -m pytest tests/test_f06_command_injection.py`: more shell
  payloads, a label that tries to leave the export folder, Windows device
  names rejected, a refused export writes nothing, the module imports nothing
  that can start a process, an escaping attachment symlink left out of the
  archive, and a symlinked ticket directory refused.
- `python -m pytest`: the whole suite, including the functional test that
  exports a ticket on both variants and reads the zip back.
- `python scripts/scan_compare.py`: Bandit B602 and B404 report
  `vulnerable/exports.py` and no longer report `fixed/exports.py`.
- `python scripts/check_fix_branches.py` on `main` checks that this branch
  refuses F-06 and leaves the other five exploits working.
- Not yet run on GitHub. CI runs when this branch is pushed. The exploit was
  written to work in both `cmd.exe` and `sh`.

## What this does not cover

The new archive has no directory entry, so it is not byte-identical to the
old one. The files inside are the same. Exports with the same label overwrite
each other. No size limit. The other five planted flaws are still present on
this branch by design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. No person has reviewed this
change yet. All data and keys are synthetic.

Review status: pending. No person has reviewed this change yet. The owner updates this line to `completed` after reviewing (see docs/pull-requests/README.md).
