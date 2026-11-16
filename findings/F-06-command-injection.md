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
`zipfile` module, and the label is limited to characters that are safe in a
file name:

```python
_LABEL = re.compile(r"[A-Za-z0-9_-]{1,64}")
...
if not _LABEL.fullmatch(label):
    raise InvalidInput("export label may use only letters, digits, _ and -")
...
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
    for name in names:
        bundle.write(os.path.join(source, name), arcname=f"{ticket.id}/{name}")
```

The cause is that input reached a command interpreter. The fix removes the
interpreter, so there is nothing left to inject into. That is stronger than
quoting the label, and stronger than `shell=False` with an argument list,
which still starts a process and still passes the label to a program that may
parse it.

The allow-list is a second, separate fix for a second problem: the label
becomes a file name, so without it `../x` would write the archive outside the
export folder. `fullmatch` is used on purpose. `match` with `$` would accept a
trailing newline.

A cross-vendor review (GPT-6.1) found two gaps in the first version, now
closed. First, the allow-list still accepted Windows reserved device names
(`NUL`, `CON`, `COM1` and so on); appending `.zip` does not make `NUL.zip` an
ordinary file on Windows, so an exact device basename is now rejected,
case-insensitively. Second, the export handed every directory entry straight
to `zipfile.write`, which follows a file symlink, so a planted link in the
ticket folder would be read and leaked. The export now confines the ticket
folder the same way the attachment store does (a symlinked ticket directory
is refused) and skips any entry whose resolved path leaves the folder:

```python
for name in names:
    entry = folder / name
    if entry.resolve().parent != folder:
        continue  # a link that points outside the ticket folder
    bundle.write(entry, arcname=f"{ticket.id}/{name}")
```

See the exact change with `git diff --no-index vulnerable/exports.py fixed/exports.py`.

## What the fix does not cover

- The archive is not byte-identical to the old one. The old command also
  stored a `3/` directory entry. The files inside are the same
  (`tests/test_functional.py::test_export_writes_a_zip_of_the_attachments`
  runs against both variants).
- A symlink is skipped even when it points to a file inside the same ticket
  folder, so a legitimate in-folder link would be left out of the archive.
  Attachments are ordinary files here, so nothing is lost in practice.
- An export with an existing label overwrites the earlier archive. Labels are
  not namespaced per user.
- There is no limit on archive size.
- `test_export_module_cannot_start_a_process` checks this one module's
  imports. It does not stop someone adding a shell call elsewhere. Bandit
  B602 in CI is the control that watches for that.

## Regression test

- `tests/test_exploits.py::test_exploit[F-06-fixed]` runs the exploit against
  `fixed/` and requires it to be refused. `test_exploit[F-06-vulnerable]`
  requires the same exploit to succeed against the old code.
- `tests/test_f06_command_injection.py` checks more shell payloads, a label
  that tries to leave the export folder, Windows reserved device names
  rejected case-insensitively, a refused export writes nothing, that the fixed
  module imports nothing that can start a process, an attachment symlink that
  points out of the folder left out of the archive
  (`test_an_attachment_symlink_out_of_the_folder_is_not_exported`), and a
  symlinked ticket directory refused. The symlink tests skip only where the
  OS cannot create symlinks.
