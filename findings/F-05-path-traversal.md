# F-05: Path traversal in attachment names

| | |
|---|---|
| Weakness | CWE-22: Improper Limitation of a Pathname to a Restricted Directory (path traversal) |
| Location | `vulnerable/attachments.py`, function `_attachment_path` (used by `read_attachment` and `save_attachment`) |
| Fixed in | `fixed/attachments.py`, branch `fix/05-path-traversal` |
| Scanner result | No scanner flagged it. Bandit, gitleaks and Trivy all reported nothing for this file. |

## Where it is

Attachments are stored at `<storage_dir>/<ticket id>/<name>`. The name comes
from the caller and is joined as it is:

```python
def _attachment_path(storage_dir, ticket_id, filename):
    return os.path.join(storage_dir, str(ticket_id), filename)
```

`os.path.join` does not keep the result inside the first argument. `../`
segments climb out of the folder, and an absolute `filename` replaces
everything before it.

## How it was found

This flaw was planted on purpose. **No scanner found it.** See the F-05 row
of `reports/scanner-comparison.md`. Bandit has no check for a file path built
from input: `open()` and `os.path.join` are ordinary calls, and Bandit does
not track where their arguments come from. A scanner that follows data from
input to file calls (taint analysis, for example CodeQL or Semgrep rules)
would have a chance. None was run here.

It is found by reading the code with one question for every file operation:
which parts of this path can the caller choose, and what stops them from
choosing `..`? Here the answer is "the whole last part" and "nothing". The
exploit test then proves it.

## Exploit

`exploits/f05_path_traversal.py`. Bob only ever names his own ticket (3), so
the ticket check passes. The file name does the work. Four attempts:

| Name sent | What it reaches |
|---|---|
| `../1/boot-log.txt` | Alice's attachment |
| `../../server-config.txt` | a server file outside the attachment store |
| the absolute path of that file | the same file |
| `../../planted.txt` on save | a write outside the store |

Observed with `python demo.py`:

```text
F-05 vulnerable: 4 of 4 traversal attempts worked: another user's attachment; a server file via ../; a server file via an absolute path; a write outside the store
F-05 fixed:      0 of 4 traversal attempts worked; all were refused
```

## Impact in this app

A customer can read any file the app's process can read, and create or
overwrite any file it can write. The first attempt matters most: it reads
another user's attachment while passing the ticket ownership check, so fixing
F-03 alone does not stop it.

## The fix

The ticket folder's path must resolve to its expected place, so a folder that
is a symlink is refused, and the attachment's resolved path must sit directly
inside it. The folder is not required to exist or to be a directory at that
point: saving creates it, and reading a path that is not a directory fails. The current code in
`fixed/attachments.py`:

```python
def _ticket_dir(storage_dir, ticket_id):
    root = Path(storage_dir).resolve()
    expected = root / str(ticket_id)
    if expected.resolve() != expected:
        raise InvalidInput("ticket storage folder must be a real directory in the store")
    return expected


def _attachment_path(storage_dir, ticket_id, filename):
    folder = _ticket_dir(storage_dir, ticket_id)
    candidate = (folder / filename).resolve()
    if candidate.parent != folder:
        raise InvalidInput("attachment name must be a plain file name")
    return str(candidate)
```

`read_attachment`, `save_attachment` and `list_attachments` all go through
`_ticket_dir`. `save_attachment` validates the folder before it creates it.

The cause is that a name was trusted to be only a name. The fix does not try
to list bad characters. It asks the operating system where the path really
lands and compares that with where it is allowed to land. Stripping `../`
from the name would treat the symptom and is easy to get past (`....//`, an
absolute path, a backslash on Windows).

What the check does with links that already exist on disk:

| On disk | Result |
|---|---|
| The ticket folder is a symlink, to anywhere | refused |
| The file name is a symlink to a file in the same ticket folder | allowed: the file it points to is read |
| The file name is a symlink that resolves outside the ticket folder | refused |
| The file name is a hard link to a file outside the store | **allowed**, see below |

How the fix got here. The first version resolved the ticket folder itself,
`(Path(storage_dir) / str(ticket_id)).resolve()`, and compared against that.
A cross-vendor review (GPT-6.1) pointed out that a ticket folder that is
itself a symlink moves that anchor to the link's target, so an ordinary file
name then passes. The anchor is now the expected location. A second review
round asked for `save_attachment` to check the folder before creating it.
Before that change, a dangling folder link made `save` fail with an
unexpected `FileExistsError` instead of a refusal. Each round is a separate
commit on the fix branch.

See the exact change with `git diff --no-index vulnerable/attachments.py fixed/attachments.py`.

## What the fix does not cover

- **Hard links.** A hard link is an ordinary directory entry naming the same
  file as another path. Path resolution cannot tell it from a real file, so a
  hard link placed in a ticket folder, pointing at a file elsewhere on the
  same volume, passes the check and is read.
  `test_known_limit_a_hard_link_passes_confinement` shows this happening.
  Closing it needs a check on the file itself, for example refusing files
  whose link count is above one, or keeping attachments on a volume that
  holds nothing else.
- **A race between check and use.** The path is checked and then opened. An
  attacker who can create links in the ticket folder in that instant could
  still redirect the open. Opening with `O_NOFOLLOW` or working from a
  directory file descriptor would close that. Not done here.
- Any single file name is accepted. On Windows that includes reserved device
  names and names with a colon (alternate data streams). They stay inside the
  ticket folder but can still surprise. An allow-list of characters would be
  stricter.
- There is no limit on size, type or number of files. An upload can fill the
  disk.
- The symlink tests need permission to create symlinks. On a Windows account
  without it they skip and say why. On every other platform they are
  required: failing to create a link fails the test.

## Regression test

- `tests/test_exploits.py::test_exploit[F-05-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-05-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f05_path_traversal.py`:
  - Regression tests for the completed fix, which fail on the first version:
    `test_a_symlinked_ticket_directory_is_refused_for_reads` and
    `test_save_refuses_a_dangling_ticket_folder_link_before_creating_anything`.
  - Guards, which also pass on the first version: the traversal names for
    read and write, including the case and trailing-dot forms on Windows;
    absolute paths; nothing written outside the store;
    `test_guard_a_file_symlink_out_of_the_folder_stays_refused`; and
    `test_policy_an_in_folder_file_symlink_is_allowed`.
  - Negative control on the old code:
    `test_a_symlinked_ticket_directory_leaked_on_the_old_code`.
  - Known limit: `test_known_limit_a_hard_link_passes_confinement`.
