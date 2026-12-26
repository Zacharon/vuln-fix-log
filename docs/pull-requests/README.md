# Opening the six fixes as pull requests

`main`, `vulnerable-baseline` and the six fix branches are pushed to GitHub.
The six fix pull requests have not been opened yet. This page lists the
commands that push the branches and open them. No script here pushes or opens
anything.

## What exists locally

| Branch | What it is |
|---|---|
| `main` | The finished repository: baseline, all six fix branches merged, then reports and docs. |
| `vulnerable-baseline` | The commit all fixes start from. `fixed/` is still an exact copy of `vulnerable/` and all six fixes are marked pending in `pending-fixes/`. |
| `fix/01-sql-injection` to `fix/06-command-injection` | One or more commits on top of the baseline: the fix, its regression tests, its write-up and its PR text, plus any review follow-ups. `reports/fix-branches.md` lists every commit. |

Every commit on a fix branch changes only that finding's own files, or only
the one shared file `tests/test_findings_docs.py`, which must then match
`main` exactly. So the six pull requests do not conflict with each other and
can be reviewed or merged in any order; each also shows that one shared test
file. `python scripts/check_fix_branches.py` checks all of this commit by
commit, and `reports/fix-branches.md` is its committed result.

The pull requests target `vulnerable-baseline`, not `main`. `main` already
contains every fix, so a pull request into `main` would show no changes.
Against the baseline, each one shows exactly one fix.

## Commands

Run from the repository root, on `main`, with a clean working tree. Replace
the remote URL with the real one.

```bash
git remote add origin https://github.com/<user>/<repository>.git
```

Push `main`, the baseline and the six fix branches in one command, so CI on
`main` can see every branch:

```bash
git push -u origin main vulnerable-baseline fix/01-sql-injection fix/02-hardcoded-api-key fix/03-idor-ticket-access fix/04-weak-password-hash fix/05-path-traversal fix/06-command-injection
```

Open one pull request per fix. Each body is the committed text for that fix:

```bash
gh pr create --base vulnerable-baseline --head fix/01-sql-injection --title "Fix F-01: SQL injection in ticket search (CWE-89)" --body-file docs/pull-requests/01-sql-injection.md
gh pr create --base vulnerable-baseline --head fix/02-hardcoded-api-key --title "Fix F-02: Hardcoded notifier API key (CWE-798)" --body-file docs/pull-requests/02-hardcoded-api-key.md
gh pr create --base vulnerable-baseline --head fix/03-idor-ticket-access --title "Fix F-03: Any user can read or close any ticket (IDOR) (CWE-639)" --body-file docs/pull-requests/03-idor-ticket-access.md
gh pr create --base vulnerable-baseline --head fix/04-weak-password-hash --title "Fix F-04: Passwords stored as unsalted MD5 (CWE-916)" --body-file docs/pull-requests/04-weak-password-hash.md
gh pr create --base vulnerable-baseline --head fix/05-path-traversal --title "Fix F-05: Path traversal in attachment names (CWE-22)" --body-file docs/pull-requests/05-path-traversal.md
gh pr create --base vulnerable-baseline --head fix/06-command-injection --title "Fix F-06: OS command injection in ticket export (CWE-78)" --body-file docs/pull-requests/06-command-injection.md
```

`python scripts/check_fix_branches.py --commands` prints the push and
`gh pr create` lines from the findings registry. A test compares this page
with that output, so the list cannot drift from the branches.

## Things to know before running them

- **Read the pull request texts first, and record each review on `main`.**
  Each text ends with an AI-authorship disclosure and one line,
  `Review status: pending. No person has reviewed this change yet.` After you
  review a change, replace that whole line in the file on `main` (the file
  `gh pr create --body-file` reads) with this, filling in all three
  placeholders:

  ```text
  Review status: completed. Reviewed by <name> on <YYYY-MM-DD>: <what you checked>.
  ```

  Leave the disclosure paragraph as it is. `tests/test_findings_docs.py`
  accepts exactly two forms: `pending` with its sentence, or `completed` with
  a name, a date and what was checked, and no pending sentence anywhere. It
  applies this documented edit to every PR text and requires the result to
  pass. If the pull request is already open, paste the same line into its
  description. Leave the copies on the fix branches alone: they are the text
  as proposed and stay `pending`, and changing them would also mean
  regenerating the branch report.
- **The planted key is in the push.** `vulnerable/webhooks.py` contains the
  synthetic key on purpose. It has a made-up prefix and matches no provider
  format in GitHub's documented push-protection patterns. The branches were
  pushed with the key in them and the push was not blocked. If a later push
  is blocked, GitHub prints the reason and a link to allow that one secret.
- **CI has passed on GitHub**, on `main`
  ([run 45018416920](https://github.com/Zacharon/vuln-fix-log/actions/runs/45018416920),
  [run 51274787154](https://github.com/Zacharon/vuln-fix-log/actions/runs/51274787154))
  and on a pull request
  ([run 52025653319](https://github.com/Zacharon/vuln-fix-log/actions/runs/52025653319)).
  The workflow is also set to run for the baseline and every fix branch on
  push. It has not run on those branches yet.
- **Do not delete the fix branches after merging.** The check on `main`
  looks for all six. If you merge the pull requests into
  `vulnerable-baseline`, that branch stops being a baseline in anything but
  name. Leaving them open as the review record is the simpler choice.
- **Do not rebase or squash the fix branches.** `reports/fix-branches.md`
  records their commit ids. If history is rewritten, run
  `python scripts/check_fix_branches.py` on `main` and commit the result.
