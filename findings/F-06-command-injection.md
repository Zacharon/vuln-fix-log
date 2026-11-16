# F-06: OS command injection in ticket export

| | |
|---|---|
| Weakness | CWE-78: Improper Neutralization of Special Elements used in an OS Command (OS command injection) |
| Location | `vulnerable/exports.py`, function `export_ticket` |
| Fixed in | `fixed/exports.py`, branch `fix/06-command-injection` |
| Scanner result | Bandit B602 flagged it (high severity, high confidence), and B404 flagged the `subprocess` import. gitleaks and Trivy do not look for this. |

## Where it is

The export zips a ticket's attachments by building a command line and handing
it to a shell:

```python
archive = os.path.join(export_dir, f"{label}.zip")
command = f'"{sys.executable}" -m zipfile -c {archive} {source}'
completed = subprocess.run(command, shell=True, capture_output=True, text=True)
```

`label` is the archive name the caller asked for. It ends up inside text that
a shell parses, so shell syntax in the label is executed.

## How it was found

This flaw was planted on purpose. Bandit finds it. Real output of
`python -m bandit -r vulnerable -f txt -q`:

```text
>> Issue: [B602:subprocess_popen_with_shell_equals_true] subprocess call with shell=True identified, security issue.
   Severity: High   Confidence: High
   CWE: CWE-78 (https://cwe.mitre.org/data/definitions/78.html)
   More Info: https://bandit.readthedocs.io/en/1.9.4/plugins/b602_subprocess_popen_with_shell_equals_true.html
   Location: vulnerable\exports.py:26:16
25	    command = f'"{sys.executable}" -m zipfile -c {archive} {source}'
26	    completed = subprocess.run(command, shell=True, capture_output=True, text=True)
27	    return ExportResult(archive=archive, log=completed.stdout + completed.stderr)
```

Bandit flags every `shell=True`, whatever the command is. It does not know
that `label` is user input. Here that happens to be right. The exploit below
is what confirms it.

## Exploit

`exploits/f06_command_injection.py`. Bob exports his own ticket with this
label (the path is a marker file inside the test's temporary directory):

```text
x & echo injected > "<sandbox>/injected-marker.txt" & echo 
```

`&` separates commands in both `cmd.exe` and POSIX `sh`, so one payload works
on Windows and Linux. The injected command is a harmless `echo` into a file.
The proof is that the marker file exists afterwards. Text in the export log
would not be proof, because a log could simply repeat the label.

Observed with `python demo.py`:

```text
F-06 vulnerable: the export label ran an injected echo command on the host
F-06 fixed:      label refused with InvalidInput; no injected command ran
```

## Impact in this app

Any customer can run any command as the app's operating system user: read the
database file, read other users' attachments, install something, or use the
host to reach other systems. This is the most severe of the six.

## The fix

No shell and no child process. The archive is written in-process with the
`zipfile` module. The label is limited to file-name-safe characters and may
not be a Windows reserved device name. Only files that really sit in the
ticket's folder go into the archive. The current code in `fixed/exports.py`:

```python
def _valid_label(label):
    return bool(_LABEL.fullmatch(label)) and label.upper() not in _RESERVED_DEVICE_NAMES

...
folder = _ticket_dir(storage_dir, ticket.id)   # a symlinked ticket folder is refused
...
for name in names:
    resolved = (folder / name).resolve()
    if resolved.parent != folder:
        skipped.append((name, "resolves outside the ticket folder"))
        continue
    if not resolved.is_file():
        skipped.append((name, "not a regular file"))
        continue
    bundle.write(resolved, arcname=f"{ticket.id}/{name}")
```

Skipped entries are not silent. They come back in `ExportResult.skipped` as
`(name, reason)` pairs, and the log names them, for example
`added 1 file(s); skipped 1: leak.txt (resolves outside the ticket folder)`.
The archive is written from the resolved path that was checked, not from the
original entry.

The cause is that input reached a command interpreter. The fix removes the
interpreter, so there is nothing left to inject into. That is stronger than
quoting the label, and stronger than `shell=False` with an argument list,
which still starts a process and still passes the label to a program that may
parse it.

The label rules are a second, separate fix for a second problem: the label
becomes a file name. Without the character allow-list, `../x` would write the
archive outside the export folder. Without the device-name check, `NUL`
would name the Windows null device, because appending `.zip` does not make
it an ordinary file there. `fullmatch` is used on purpose. `match` with `$`
would accept a trailing newline.

What the export does with links that already exist on disk:

| On disk | Result |
|---|---|
| The ticket folder is a symlink, to anywhere | refused |
| An entry is a symlink to a file in the same ticket folder | exported under the link's name, with that file's bytes |
| An entry is a symlink that resolves outside the ticket folder | skipped and reported |
| An entry is a directory, or a link to one | skipped and reported |
| An entry is a hard link to a file outside the store | **exported**, see below |

How the fix got here. The first version removed the shell and changed
nothing about the entries. A cross-vendor review (GPT-6.1) found that it
accepted device names, and that it passed every entry to `zipfile.write`,
which follows file symlinks, so a planted link would leak its target. A
second review round found that skipped entries vanished silently, so a
partial archive looked complete, and that the code checked `entry.resolve()`
but then opened the original entry. Each round is a separate commit on the
fix branch.

See the exact change with `git diff --no-index vulnerable/exports.py fixed/exports.py`.

## What the fix does not cover

- **Hard links.** As in F-05, a hard link in the ticket folder that points at
  a file elsewhere on the same volume looks like an ordinary file and is
  exported. `test_known_limit_a_hard_link_is_exported` shows this happening.
- **A race between check and use.** Each entry is resolved and checked, and
  then the resolved path is opened. Someone who can replace that file with a
  link in the instant between the two could still make `zipfile` follow it.
  Opening with `O_NOFOLLOW` or from a directory file descriptor would close
  that. Not done here.
- The archive is not byte-identical to the old one. The old command also
  stored a `3/` directory entry. The files inside are the same
  (`tests/test_functional.py::test_export_writes_a_zip_of_the_attachments`
  runs against both variants).
- An export with an existing label overwrites the earlier archive. Labels are
  not namespaced per user.
- There is no limit on archive size.
- `test_guard_export_module_cannot_start_a_process` checks this one module's
  imports. It does not stop someone adding a shell call elsewhere. Bandit
  B602 in CI is the control that watches for that.
- The symlink tests skip only on a Windows account that cannot create
  symlinks. On every other platform they are required.

## Regression test

- `tests/test_exploits.py::test_exploit[F-06-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-06-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f06_command_injection.py`:
  - `test_labels_outside_the_allow_list_are_refused` covers shell payloads,
    labels that leave the export folder, and the reserved device names in
    any case. The device-name cases fail on the first version.
  - Regression tests for the completed fix, which fail on the first version:
    `test_an_attachment_symlink_out_of_the_folder_is_skipped_and_reported`,
    `test_a_symlinked_ticket_directory_is_refused_for_export`, and
    `test_a_directory_in_the_ticket_folder_is_skipped_and_reported`.
  - Guards: `test_guard_a_name_that_merely_contains_a_device_word_is_still_allowed`,
    `test_guard_longest_allowed_label_still_exports`,
    `test_guard_export_module_cannot_start_a_process`, and
    `test_policy_an_in_folder_symlink_is_exported`.
  - Known limit: `test_known_limit_a_hard_link_is_exported`.
