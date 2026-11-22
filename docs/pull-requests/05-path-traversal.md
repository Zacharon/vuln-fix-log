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

`fixed/attachments.py`: the ticket folder's path must resolve to its
expected place, `storage_root / ticket_id` (a symlinked folder is refused), and the attachment's resolved
path must sit directly inside it. The check is on where the path really
lands, not on which characters the name contains. Read, write and list all go
through it, and `save` checks the folder before creating it.

Link policy: a symlinked ticket folder is refused. A file-name symlink to a
file in the same folder is allowed. One that resolves anywhere else is
refused. A hard link is not detected (see below).

History: the first version anchored the check on the resolved folder, which
a symlinked ticket folder moves. A cross-vendor review (GPT-6.1) caught that,
and a second round asked for `save` to check the folder before creating it.
Each round is a separate commit on this branch.

## How it was verified

- `python -m pytest tests/test_exploits.py -k F-05`: the exploit succeeds on
  `vulnerable/` and is refused by `fixed/`.
- `python -m pytest tests/test_f05_path_traversal.py`: regression tests for
  the completed fix (a symlinked ticket folder, a dangling folder link on
  save), guards for traversal names, absolute paths and file symlinks, a
  negative control on the old code, and the hard-link limit. The symlink
  tests skip only on a Windows account that cannot create symlinks.
- `python -m pytest`: the whole suite.
- `python scripts/scan_compare.py`: no scanner reported this flaw before the
  fix and none reports anything after. The tests are the only evidence here.
- `python scripts/check_fix_branches.py` on `main` checks each commit on this
  branch on its own, that the branch refuses F-05, and that the other five
  exploits still work.
- Not yet run on GitHub. CI runs when this branch is pushed.

## What this does not cover

Hard links pass the check. There is a short race between the check and the
open. Any single file name is accepted, including odd ones. No size or type
limits. The other five planted flaws are still present on this branch by
design.

## Who did this

This is a teaching repository. The flaw was planted on purpose. An AI agent
(Claude) planted it, wrote the exploit, wrote this fix and wrote this text,
under the direction of the repository owner. All data and keys are
synthetic.

Review status: pending. No person has reviewed this change yet.
