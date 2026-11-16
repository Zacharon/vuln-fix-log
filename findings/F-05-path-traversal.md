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

Resolve the final path and require it to sit directly inside the ticket's
folder:

```python
def _attachment_path(storage_dir, ticket_id, filename):
    folder = (Path(storage_dir) / str(ticket_id)).resolve()
    candidate = (folder / filename).resolve()
    if candidate.parent != folder:
        raise InvalidInput("attachment name must be a plain file name")
    return str(candidate)
```

The cause is that a name was trusted to be only a name. The fix does not try
to list bad characters. It asks the operating system where the path really
lands and compares that with where it is allowed to land. That one check
covers `../`, absolute paths, nested folders, backslashes on Windows, and
file names that are themselves symlinks, because `resolve()` follows links
before the comparison. Stripping `../` from the name would treat the symptom
and is easy to get past (`....//`, an absolute path, a backslash on Windows).

A first version of this fix anchored the check on the resolved ticket folder
itself, written `(Path(storage_dir) / str(ticket_id)).resolve()`. A
cross-vendor review (GPT-6.1) pointed out that if the ticket folder is itself
a pre-existing symlink to another ticket's folder, resolving it moves the
anchor to the link target, and an ordinary file name then passes. The anchor
is now the expected location, `storage_root / ticket_id`, and the resolved
folder must equal it, so a linked ticket directory is refused:

```python
root = Path(storage_dir).resolve()
expected = root / str(ticket_id)
if expected.resolve() != expected:
    raise InvalidInput("ticket storage folder must be a real directory in the store")
```

`read`, `save` and `list` all go through this check now.

Both read and write go through `_attachment_path`, so one change covers both.

See the exact change with `git diff --no-index vulnerable/attachments.py fixed/attachments.py`.

## What the fix does not cover

- A pre-existing symlink, at the ticket folder or at a file name, is refused
  now (added after review). What remains is a time-of-check to time-of-use
  race: an attacker who can create a symlink in the ticket folder in the
  instant between the check and the `open()` could still redirect it. Opening
  with `O_NOFOLLOW` or working from a directory file descriptor would close
  that. Not done here.
- Any single file name is accepted. On Windows that includes reserved device
  names and names with a colon (alternate data streams). They stay inside the
  ticket folder but can still surprise. An allow-list of characters would be
  stricter.
- There is no limit on size, type or number of files. An upload can fill the
  disk.
- The symlink test is skipped on machines that cannot create symlinks, which
  is usual on Windows. It runs on Linux.

## Regression test

- `tests/test_exploits.py::test_exploit[F-05-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-05-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f05_path_traversal.py` checks more names for read and write
  (including case and trailing-dot forms on Windows), absolute paths, that
  nothing appears outside the store, a file name that is a symlink out of the
  folder (`test_a_file_symlink_that_points_out_of_the_folder_is_refused`), and
  a ticket folder that is itself a symlink
  (`test_a_symlinked_ticket_directory_is_refused_for_reads`, with the matching
  negative control on the old code). The symlink tests skip only where the OS
  cannot create symlinks, which is usual on Windows; they run on Linux.
