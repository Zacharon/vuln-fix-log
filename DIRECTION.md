# DIRECTION

How this repository was directed, what was decided, and what went wrong on
the way. The README is the summary. This file is the record behind it.

## 1. Goal brief

The project definition the owner gave, verbatim:

> **Vulnerability Fix Portfolio**
>
> - What it is: Create a simple application with intentional, harmless
>   security flaws (like a dummy SQL injection or a hardcoded fake API key),
>   then document how you fix them.
> - Why it stands out: Hiring managers want to see you can identify and solve
>   real security problems, not just talk about them.
> - How to build it: Write a basic Python script with a SQL backend, plant a
>   flaw, and push the code to GitHub with a clear README explaining the issue
>   and your fix.

Key tips from the same source: keep it simple, document everything, use free
tools, include Mermaid architecture diagrams.

Direction added on top of that definition:

- Every claim must be executable. Each flaw gets a proof-of-exploit test that
  succeeds against the vulnerable code and fails against the fixed code.
- Five or six flaws, each a different class. SQL injection and a hardcoded
  fake key are required.
- Keep it harmless: no server, synthetic data, exploits that only target this
  app.
- Report scanner results as observed, including what scanners miss.
- Added during the build: each fix must be raisable as its own pull request
  once the repository is published, with a committed pull request text per
  fix, a command list the owner runs after publishing, and a check that the
  set of branches and texts cannot drift.

## 2. Decisions

Each entry: the choice, the alternatives, the reason.

**Side-by-side `vulnerable/` and `fixed/` packages, plus one branch per fix.**
Alternative: one package and a git history with a fix per commit. Side by
side was chosen because the tests must run one exploit against both versions
in the same process, and a reader can diff two files without knowing git.
The history requirement is met as well: `fixed/` starts as an exact copy, so
every commit that touches it is a fix.

**`vulnerable-baseline` branch, six `fix/NN-slug` branches, `main` built by
merging them.** The pull-request requirement arrived after the first design.
With both packages on one branch, a pull request needs a base where the fix
is absent. That base is `vulnerable-baseline`: the commit where `fixed/` is
still a copy of `vulnerable/`. Each fix branch started as one commit on top
of it; review follow-ups added more (section 4), and the check verifies
every commit on its own.
`main` is the baseline plus six real merge commits, then docs and reports.
Alternative considered: publish `main` at the baseline and merge the pull
requests on GitHub. Rejected because it needs a multi-step publish that
cannot be rehearsed locally, and `main` would be unfinished until the last
merge.

**Marker files in `pending-fixes/` instead of a list in code.** The first
version had a `PENDING_FIXES` set in one Python line. Six branches editing
that one line would conflict with each other. Now each flaw has its own
marker file and the fix branch deletes it. The exploit test for a pending
flaw is a strict expected failure, so a marker left behind on a fixed flaw
fails the suite and cannot be used to hide a regression.

**One shared file on the fix branches.** Each branch's PR text is checked
by the branch's own copy of `tests/test_findings_docs.py`, which is not one
of any finding's paths. To keep those copies in line with `main` without
dropping the path rule, the branch check names that one file as shared: a
branch may change it only in a commit that changes nothing else, and only
to `main`'s exact content. Alternative: leave the branch copies stale.
Rejected because the branches would then check their PR text by a rule
`main` no longer uses. Cost: each pull request shows the same test change.

**Generated reports only on the finished tree.** Reports and the README
table are shared files. If every fix branch regenerated them, the branches
would conflict. A seventh marker, `reports-not-generated`, keeps the scripts
from writing or comparing reports until `main` deletes it in the commit that
adds them. Cost: the baseline and the fix branches carry no reports. Their
evidence is their tests and `demo.py` output.

**One module per flaw.** Each planted flaw lives in its own file. That makes
"where is it" exact, makes each fix a one-file diff, lets scanner findings be
matched to flaws by file, and is what lets the fix branches merge cleanly.
A real codebase is not laid out this way, and the README says so.

**Which six flaws.** SQL injection (CWE-89) and a hardcoded key (CWE-798)
were required. Added: broken object-level authorization (CWE-639), weak
password hashing (CWE-916), path traversal (CWE-22) and OS command injection
(CWE-78). Chosen for being common, different in kind, and cleanly provable.
Two of them (authorization, traversal) were expected to be invisible to
pattern scanners, which is the more useful result to show. Unsafe
deserialization was left out to keep to six.

**No HTTP server.** Handlers are plain functions called in-process. A server
would add a network listener to a deliberately vulnerable app for no extra
evidence. The cost is that web-layer flaws are out of scope.

**Standard library only for the app, demo and exploits.** `sqlite3`,
`hashlib`, `hmac`, `zipfile`, `subprocess` (vulnerable variant only).

**scrypt for the password fix.** OWASP's first choice is Argon2id, which
needs a third-party package. scrypt is OWASP's next choice and is in
`hashlib`. Parameters are the OWASP minimum for scrypt (N=2^17, r=8, p=1).
PBKDF2 was the other standard-library option and is OWASP's choice only where
FIPS is required. The cost is slow tests: one hash took about 2.3 seconds on
the build machine.

**The fake key: `tdk_synthetic_` plus 32 random characters.** It had to be
obviously synthetic, detectable by a scanner, and not shaped like any real
provider's credential, so that GitHub push protection has no provider pattern
to match. The prefix is made up. The random part came from Python's `secrets`
module so the entropy is real. GitHub's documentation of push protection
lists provider patterns, a short set of generic patterns (private keys,
connection strings, HTTP auth headers) and opt-in AI detection. This key
matches none of the first two. That reading has not been tested by pushing.

**CWE names from the MITRE CWE REST API**, content version 4.21.
`scripts/check_cwe.py` re-checks them.

**Scanner findings matched to flaws by file, not by rule id.** Matching by
expected rule id would assume the answer. By file, anything a scanner
reports in a flaw's module is shown, expected or not.

**Trivy included for secret scanning only.** It reports nothing in either
tree, so the comparison includes a control that shows Trivy flagging a
provider-shaped token generated at run time. Without it, "Trivy found
nothing" would be indistinguishable from "Trivy is not working". Trivy's
vulnerability and misconfiguration scanners are not used here.

**Dependencies and tools.**

| What | Version | Why |
|---|---|---|
| Python | 3.11 or newer | Built on 3.11. CI also runs 3.13. |
| pytest | 9.2.0 | Tests |
| Bandit | 1.9.4 | Python static analysis in the scanner comparison |
| gitleaks | 8.30.1 | Secret scanning. External binary, found on PATH or via `GITLEAKS_BIN`. |
| Trivy | 0.76.2 | Secret scanning. External binary, found on PATH or via `TRIVY_BIN`. |
| actionlint | 1.7.12 | Lints the workflow. Run by hand, not in CI. |
| uv | 0.12.15 | Used once to compile `requirements-dev.txt` with hashes. Not needed to run anything. |
| actions/checkout | v7.0.1 | Pinned to its commit id, looked up with `gh api` |
| actions/setup-python | v7.1.0 | Pinned to its commit id, looked up with `gh api` |

`requirements-dev.txt` pins every package with hashes and installs with
`pip install --require-hashes`. In CI, gitleaks and Trivy are downloaded at
those versions and checked against SHA-256 values taken from each project's
release checksum file.

## 3. Corrections

> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief above in one autonomous run. Entries below are real or absent. The owner adds entries as they review.

## 4. What the AI got wrong

Real failures from the build, in the order they happened.

1. **First fake key was invisible to gitleaks.** The first candidate was
   `tdk_fake_` plus random characters. gitleaks reported nothing. Testing a
   dozen shapes showed its default generic rule skips values containing
   `fake`, `example`, `demo` or `notreal`, and flags `test` and `synthetic`.
   The key was changed to `tdk_synthetic_...`. If this had not been tested,
   the repository would have claimed a detection that does not happen.
2. **CWE names recalled from memory were out of date.** The remembered names
   for CWE-89, CWE-22 and CWE-78 ended with a bracketed common name. The CWE
   API returns them without it. Caught before anything was written, because
   the names were looked up.
3. **Guessed a Trivy flag.** The code called
   `trivy version --format json --skip-version-check`. That flag does not
   exist on the `version` command and the script died with a traceback. Fixed
   by reading `trivy version --help`, and tool errors now end in a readable
   message.
4. **A regression test asserted the wrong thing.** The first F-01 test
   required that `{term}` not appear in `fixed/search.py`. The correct fix
   builds the LIKE pattern with an f-string, so the test failed on correct
   code. Replaced with a check on the syntax tree that every query passed to
   `execute` is a constant string.
5. **Assumed the two exports produce the same archive.** The functional test
   expected one entry in the zip. The old command also stores a directory
   entry. The test now compares files only, and the F-06 write-up records the
   difference.
6. **Shell heredocs mangled escape sequences, twice.** Patching files through
   a shell heredoc turned `\n` inside Python string literals into real line
   breaks, leaving a syntax error in `scripts/scan_compare.py` and later in
   `tests/test_reports.py`. Both were caught on the next run and fixed by
   editing the files directly.
7. **Two claims in the write-ups went beyond the evidence.** The F-05 text
   said the fix covers Windows drive-letter paths, which no test exercised,
   and the F-04 text gave a figure for guessing speed that nothing here
   measured. Both were removed.
8. **The first design could not support one pull request per fix.** It kept
   the pending list in one line of code and committed reports on every
   branch. When the pull-request requirement arrived, that would have made
   the six branches conflict. Redesigned with marker files and
   finished-tree-only reports (see Decisions).
9. **The run was interrupted.** The build stopped at a usage limit partway
   through and resumed from the files on disk. Nothing had been committed at
   that point, so the commit history was built once, afterwards, by replaying
   the finished files in order with the tests run before each commit.

10. **A hand-typed number nearly went into the README.** The draft of the
    negative-controls table said how many wrong branch shapes the check
    reports. That count was typed, not generated. It was reworded before the
    README was committed.
11. **The Linux check could not use a virtual environment.** The WSL
    distribution has no `ensurepip`, so `python3 -m venv` failed. Worked
    around by installing the pinned Linux wheels into a temporary folder
    from Windows and pointing `PYTHONPATH` at it. Nothing was installed in
    the distribution.
12. **A mis-escaped command ran in the wrong directory.** The first attempt
    at the Linux fresh-clone check lost its shell variables to quoting, so
    instead of a temporary folder it changed into an unrelated repository
    that already existed in the WSL distribution and ran
    `python3 demo.py --check` there. That repository's own `demo.py`
    rejected the unknown flag and did nothing, and its `git status` was
    clean afterwards. The command left one stray error file and one empty
    temporary directory, both removed. The check was rerun from a script
    file with a guarded temporary directory.

### Round 2: caught by cross-vendor review

An independent review by a different vendor's model (GPT-6.1) read the fixed
code and returned three findings. All three were real, confirmed here by
static reading before fixing. Each was completed with a follow-up commit on
its own fix branch, then merged into `main` again; the first incomplete fix
and the review-driven follow-up are both kept in the history on purpose.

13. **Path confinement was incomplete for pre-existing symlinks (F-05).** The
    first fix anchored the check on `(storage / ticket_id).resolve()`. If the
    ticket folder is itself a symlink to another ticket's folder, resolving it
    moves the anchor to the target, so an ordinary file name passes. The
    anchor is now the expected location `storage_root / ticket_id`, and the
    resolved folder must equal it. `read`, `save` and `list` all go through
    the check. New tests:
    `tests/test_f05_path_traversal.py::test_a_symlinked_ticket_directory_is_refused_for_reads`
    and `::test_a_file_symlink_that_points_out_of_the_folder_is_refused`, each
    with a negative control on the old code. Before: a linked ticket directory
    was followed and its files read. After: refused with `InvalidInput`.
14. **The export followed file symlinks and accepted device-name labels
    (F-06).** `export_ticket` handed every directory entry to `zipfile.write`,
    which follows a file symlink, so a planted link in the ticket folder would
    be read and leaked; and the label allow-list accepted Windows reserved
    device names such as `NUL`, which `.zip` does not make ordinary. The
    export now confines the ticket folder the same way and skips any entry
    whose resolved path leaves it, and an exact device basename is rejected
    case-insensitively. New tests:
    `tests/test_f06_command_injection.py::test_an_attachment_symlink_out_of_the_folder_is_not_exported`,
    `::test_a_symlinked_ticket_directory_is_refused_for_export`, and the
    reserved names added to `test_labels_outside_the_allow_list_are_refused`.
    Before: the linked file was exported and device-name labels were accepted.
    After: the link is skipped and device names are refused.
15. **Recording a review would have broken CI (finding 3).**
    `tests/test_findings_docs.py` required the literal `No person has reviewed`
    in every PR draft, while `docs/pull-requests/README.md` told the owner to
    edit that line after reviewing. The test now validates a `Review status:`
    field that may read `pending` or `completed`, and always requires the
    AI-authorship disclosure, so recording a review no longer fails the build.
    `scripts/check_fix_branches.py` also assumed one commit per branch; it now
    measures each branch against the baseline and allows the follow-up commit
    as long as only that finding's paths change, there are no merges, and every
    commit is a fix for that finding.

### Round 3: caught by the cross-vendor re-review

The same reviewer (GPT-6.1) re-read the round-2 changes. It confirmed that
the confinement design is sound and that all six branches stayed inside
their own paths. It returned four findings and five notes. Each was checked
here by reading the code before fixing, and none was disputed. Where a test
is called a regression test below, it was run against the earlier code and
seen to fail there.

16. **The branch check looked only at the final diff.** A commit that
    changed an unrelated file, followed by one reverting it, left no trace in
    `git diff baseline tip`, and matching subjects would pass. The check now
    reads each commit's own paths with `git diff-tree` and keeps the
    final-diff check. Negative control:
    `tests/test_fix_branches.py::test_negative_control_a_change_and_its_revert_is_rejected_on_a_real_branch`
    builds a real throwaway repository with that history. Its final diff
    looks clean, and the check reports both smuggling commits.
17. **The review-status repair did not reach the fix branches, and main was
    too lenient.** Each branch still carried the old test demanding the
    pending sentence, and main accepted a missing or invalid status whenever
    that sentence was present. Main now requires exactly one valid
    `Review status:` line. `completed` must name the reviewer, the date and
    what was checked, and no pending sentence may remain. The pending
    sentence now lives only on that line, so recording a review is a
    one-line edit, and that documented edit is applied to every PR text in a
    test. Trade-off: the test file is not one of any finding's paths, so
    bringing each branch's copy in line breaks the strict "only this
    finding's paths" rule. Rather than leave six stale copies, the rule now
    names one shared file, `tests/test_findings_docs.py`, which a branch may
    change only in a commit of its own and only to `main`'s exact content.
    Cost: each of the six pull requests shows the same test change.
18. **Skipped export entries vanished silently.** A partial archive was
    reported as plain success. `ExportResult.skipped` now lists each entry
    left out with its reason, and the log names them
    (`test_an_attachment_symlink_out_of_the_folder_is_skipped_and_reported`,
    `test_a_directory_in_the_ticket_folder_is_skipped_and_reported`; both
    fail on the round-2 code).
19. **The write-ups misdescribed the completed fix.** The F-06 write-up said
    an in-folder file symlink is skipped. It is exported, because it
    resolves inside the folder. The F-05 write-up said every pre-existing
    file symlink is refused, but one pointing inside the folder is allowed.
    Both "The fix" sections showed the obsolete first code before the
    current code, and the fix-branch report and README said one commit per
    branch. Both write-ups now lead with the current code and give the exact
    link policy as a table, with `test_policy_*` tests pinning it. The commit
    counts now come only from `scripts/check_fix_branches.py`.
20. **Reviewer notes, each fixed or documented.**
    - `save_attachment` created the ticket folder before validating it. It now
      validates first.
      `test_save_refuses_a_dangling_ticket_folder_link_before_creating_anything`
      failed on the round-2 code with `FileExistsError` instead of a refusal.
    - The export checked `entry.resolve()` but opened the original entry. It
      now opens the path it checked, and the remaining check-then-use window
      is documented in F-06, as it already was in F-05.
    - Hard links pass confinement, because path resolution cannot see them.
      This is documented in both write-ups and shown by
      `test_known_limit_a_hard_link_passes_confinement` and
      `test_known_limit_a_hard_link_is_exported`.
    - The file-symlink read test also passed on the round-1 code. It is now
      named and described as a guard
      (`test_guard_a_file_symlink_out_of_the_folder_stays_refused`). Each
      write-up names which tests fail on the first version and which are
      guards. Running the round-3 tests against the round-1 code (`21f37c5`)
      fails every test called a regression test and passes every guard.
    - The symlink tests skipped on any error. They now skip only on Windows,
      where an account can lack the privilege, and fail everywhere else, so a
      Linux CI run cannot skip them silently.
21. **My own mistake while fixing round 3.** The first draft of the new F-06
    guards checked `result.skipped`, and the import guard required `pathlib`.
    Neither exists in the first version, so those "guards" would have failed
    there, which contradicts the label. It was noticed by reading the tests
    against their labels before anything was committed. The guards now check
    only behaviour the first version already had, and the run against the
    round-1 code confirmed they pass there.

### Follow-up round, 2026-11-22

A review of the portfolio by another AI vendor, and one finding of my own,
led to follow-up commits on five fix branches, merged into the branch
`sprint/20261122-followup` the way the earlier rounds merged into `main`; `main`
is then fast-forwarded to that branch:

- F-02: `handle_webhook` raised a bare `TypeError` from `hmac.compare_digest`
  for a signature that is not ASCII text (bytes, `None`, a non-ASCII
  character). It still refused the callback, but not as one of the app's own
  errors. It now raises `InvalidSignature`.
  `test_a_signature_that_is_not_ascii_text_is_an_invalid_signature` fails with
  the check removed. `vulnerable/` keeps the old behaviour.
- F-01: the write-up showed the customer's search as if it were every
  caller's; agents search every ticket with the same bound parameters.
- F-03: the write-up and PR text said every caller goes through `get_ticket`;
  every user-initiated action on a single ticket does, `close_ticket` runs its
  own update after it, `list_tickets` applies the rule in its own query, and
  the signed notifier webhook closes a ticket with no user.
- F-04: the 128 MiB cost is per password check; an unknown username returns
  before hashing.
- F-05: `_ticket_dir` checks where the folder path resolves, not that it is a
  directory. Write-up, PR text and docstring corrected.

A review of those commits by the same vendor found three of the sentences
still too broad: F-02's PR text (the format check comes before the key
lookup), F-03's claim (user-initiated actions only), and F-04's cost (it falls
on checks that reach scrypt). Each got one more commit on its branch.
`reports/fix-branches.*` and the README's summary were regenerated. Suite:
209 passed.

## 5. Verification

Each README claim and the command that checks it. Run from the repository
root with the dev requirements installed. The scanner commands also need
gitleaks and Trivy on PATH, or `GITLEAKS_BIN` and `TRIVY_BIN` set.

| README claim | Command | Passes when |
|---|---|---|
| Each exploit works on `vulnerable/` and is refused by `fixed/` | `python demo.py --check` | Exit 0, and the summary line reads 6 of 6 and 6 of 6 |
| The same, as tests, with the "refused" assertion shown failing on old code | `python -m pytest tests/test_exploits.py` | All pass |
| The fixes did not break legitimate use | `python -m pytest tests/test_functional.py` | All pass, each test run against both variants |
| Every number in the findings table | `python scripts/build_readme.py --check` | Exit 0: README matches the committed reports |
| The exploit report is current | `python demo.py --check` | Exit 0 |
| The scanner comparison is current, and `fixed/` has no findings | `python scripts/scan_compare.py --check` | Exit 0 and `GATE PASSED` |
| Scanners missed F-03 and F-05 | `python scripts/scan_compare.py` | The "Missed by every scanner" line |
| Each negative control in the README table | `python -m pytest -k negative_control` and `python -m pytest tests/test_exploits.py -k regression_assertion` | All pass |
| Each fix is one branch that fixes exactly one flaw | `python scripts/check_fix_branches.py --check` | Exit 0, six branches `ready` |
| Each branch's own test suite passes | `python scripts/check_fix_branches.py --run-tests` | A passing summary line per branch (slow) |
| The pull request command list matches the branches | `python -m pytest tests/test_fix_branches.py` | All pass |
| The planted key appears in one file only | `python -m pytest tests/test_f02_hardcoded_api_key.py -k exactly_one_file` | Pass |
| CWE ids and names match MITRE | `python scripts/check_cwe.py` | Exit 0 (needs network) |
| The workflow is valid | `actionlint .github/workflows/ci.yml` | No output |

What was observed, and where:

- **Windows 10, Python 3.11.15, gitleaks and Trivy available.** The test
  suite ran before every commit while the history was built. At the baseline:
  75 passed, 18 skipped, 6 expected failures (the six pending fixes). At each
  fix branch tip: 87, 86, 83, 88, 91 and 90 passed for F-01 to F-06, each
  with 16 skipped and 5 expected failures. On the finished tree (commit
  `5e59321`): 156 passed, none skipped. `demo.py --check` exited 0 at every
  one of those points.
- **Each fix branch again, from a clean extract.**
  `python scripts/check_fix_branches.py --run-tests --check` exited 0 with
  the same pass counts per branch and six branches `ready`.
- **Fresh clone on Windows, new environment, Python 3.11, no gitleaks or
  Trivy on PATH.** `python demo.py` exited 0 and rewrote the reports with no
  change (`git status` stayed clean). `python -m pytest`: 150 passed, 6
  skipped. The six skips are the tests that need gitleaks or Trivy.
- **Same clone with gitleaks and Trivy.** `scan_compare.py --check`,
  `check_fix_branches.py --check`, `build_readme.py --check` and
  `demo.py --check` all exited 0.
- **Same clone on Python 3.13.15 (Windows).** 156 passed, and
  `scan_compare.py --check` exited 0, so Bandit's findings were the same
  under both Python versions.
- **Fresh clone on Linux (Ubuntu 24.04 under WSL, Python 3.12.3), without
  gitleaks or Trivy.** `demo.py --check`, `check_fix_branches.py --check` and
  `build_readme.py --check` exited 0, so the reports made on Windows matched
  byte for byte. `python3 -m pytest`: 148 passed, 6 skipped. The command
  injection exploit ran through `sh` there, and the symlink test ran.
- **`python scripts/check_cwe.py`** exited 0 against CWE content version 4.21.
- **`actionlint`** 1.7.12 reported nothing for the workflow.
- **GitHub Actions (Ubuntu 26.04), on [pull request #2](https://github.com/Zacharon/vuln-fix-log/pull/2),
  2026-12-26** ([run 52025653319](https://github.com/Zacharon/vuln-fix-log/actions/runs/52025653319)).
  198 passed and 6 skipped on Python 3.11.18, and the same on 3.13.18. The
  scanner job downloaded gitleaks and Trivy, both checksums matched, the
  Linux result matched the report made on Windows, and all six fix branches
  were `ready`.
- **Push protection.** GitHub accepted the push with the synthetic key in
  `vulnerable/webhooks.py`.

The local counts are observations at commit `5e59321` and the GitHub counts at
commit `f221cf0`, not generated text. They go stale when tests are added. The
commands in the table are the check.

Not verified:

- **The fix branches on GitHub.** The workflow is set to run for each of them
  on push and has not run on any. Their results above are local.
- **Why earlier pushes started nothing.** The pushes to `main` before
  2026-12-26 did not start the workflow. The cause is not known.
- **No human review.** See section 3.

## 6. Out of scope

- A web layer, sessions, cookies, CSRF, XSS, TLS and security headers.
- Dependency vulnerabilities and container or infrastructure scanning. The
  app has no runtime dependencies.
- Taint-tracking analysis (CodeQL, Semgrep).
- Rate limiting, password policy, MFA and a migration path for old password
  hashes. Named as gaps in the F-04 write-up.
- Secrets management beyond an environment variable, and replay protection
  on the webhook. Named as gaps in the F-02 write-up.
- Rewriting git history to remove the planted key. It is kept on purpose as
  the "before" half of the demo.
- Finding unknown flaws in real software. Every flaw here was planted.
- Any compliance claim.
