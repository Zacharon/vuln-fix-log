Fixes finding F-05, path traversal in attachment names (CWE-22). One fix, its
regression tests and its write-up. Base branch: `vulnerable-baseline`.

## Finding

`_attachment_path` in `attachments.py` joins the caller's file name onto the
ticket folder with `os.path.join` and no check. `../` segments or an absolute
path leave the folder, for reads and for writes. No scanner reports this.
Full write-up: `findings/F-05-path-traversal.md`.

## Proof of exploit

`exploits/f05_path_traversal.py`: a customer names only their own ticket, so
the ownership check passes, and uses the file name to read another user's
attachment, read a server file two ways, and write a file outside the store.
On this branch `python demo.py` shows:

```text
F-05 vulnerable: 4 of 4 traversal attempts worked: another user's attachment; a server file via ../; a server file via an absolute path; a write outside the store
F-05 fixed:      0 of 4 traversal attempts worked; all were refused
```

## The fix

`fixed/attachments.py`: resolve the final path, then require its parent to be
exactly the ticket's folder. The check is on where the path really lands, not
on which characters the name contains, so it also covers nested folders,
backslashes on Windows and file-name symlinks. Read, write and list share the
check.

A cross-vendor review (GPT-6.1) caught that the first version anchored the
check on the resolved ticket folder, so a ticket folder that is itself a
pre-existing symlink would be followed. The anchor is now the expected
location `storage_root / ticket_id`, and the resolved folder must equal it.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-05`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`. Before this commit the `fixed`
  case was a strict expected failure. Deleting
  `pending-fixes/F-05-path-traversal` turns it into a required pass.
- `python -m pytest tests/test_f05_path_traversal.py`: more names for read
  and write (case and trailing-dot forms on Windows), absolute paths, nothing
  written outside the store, a file-name symlink and a symlinked ticket
  directory, each with a negative control on the old code (symlink tests skip
  only where the OS cannot create symlinks).
- `python -m pytest`: the whole suite, including the functional test that
  round-trips names with spaces, double dots and a leading dot on both
  variants.
- `python scripts/scan_compare.py`: no scanner reported this flaw before the
  fix and none reports anything after. The tests are the only evidence here.
- `python scripts/check_fix_branches.py` on `main` checks that this branch
  refuses F-05 and leaves the other five exploits working.
- Not yet run on GitHub. CI runs when this branch is pushed.

## What this does not cover

There is a short gap between the check and the open (a race with someone who
can create symlinks in the folder). Any single file name is accepted,
including odd ones. No size or type limits. The other five planted flaws are
still present on this branch by design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. No person has reviewed this
change yet. All data and keys are synthetic.

Review status: pending. No person has reviewed this change yet. The owner updates this line to `completed` after reviewing (see docs/pull-requests/README.md).
