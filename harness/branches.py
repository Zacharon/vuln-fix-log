"""Check that every finding has a fix branch that can be opened as a PR.

Layout this verifies:

- ``vulnerable-baseline``: the commit where fixed/ is still a copy of
  vulnerable/ and all six fixes are pending.
- ``fix/NN-slug``: one branch per finding, one or more commits on top of the
  baseline. Every commit is checked on its own, not only the final diff, so a
  change that a later commit reverts cannot slip through. A commit may change
  only that finding's five paths (see Finding.fix_paths), or only the shared
  paths in SHARED_BRANCH_PATHS, whose content must then match main exactly.
- ``main``: the baseline plus all six branches merged, then docs and reports.

For each branch the tree is extracted from git into a temporary directory
and ``demo.py`` is run inside it. Before the fix every exploit must work
against fixed/. After it, exactly that branch's exploit must be refused and
the other five must still work. So each branch is shown to fix one flaw and
only one.
"""

import io
import json
import subprocess
import sys
import tarfile
import tempfile

from .registry import BASELINE_BRANCH, FINDINGS
from .textio import REPO_ROOT, markdown_table, text_table

PUBLISH_DOC = "docs/pull-requests/README.md"

# Files every fix branch carries a copy of and may update, but only in a
# commit of their own and only to the exact content they have on main. The
# PR-text test is the one such file: each branch's PR text is checked by the
# branch's own copy of it.
SHARED_BRANCH_PATHS = frozenset({"tests/test_findings_docs.py"})


class GitError(Exception):
    """git is missing, or this is not a clone with the expected history."""


def git(*args, binary=False, cwd=REPO_ROOT):
    try:
        completed = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, check=False
        )
    except FileNotFoundError:
        raise GitError("git is not installed or not on PATH") from None
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        raise GitError(f"git {' '.join(args)} failed: {message}")
    return completed.stdout if binary else completed.stdout.decode("utf-8").strip()


def resolve_branch(name):
    """Commit id of a local branch, or of the same branch on origin, or None."""
    for ref in (f"refs/heads/{name}", f"refs/remotes/origin/{name}"):
        try:
            return git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        except GitError:
            continue
    return None


def is_ancestor(older, newer):
    try:
        git("merge-base", "--is-ancestor", older, newer)
    except GitError:
        return False
    return True


def branch_commits(base, tip, cwd=REPO_ROOT):
    """Every commit in base..tip, oldest first, with the paths it changes."""
    shas = git("rev-list", "--reverse", f"{base}..{tip}", cwd=cwd).split()
    return [
        {
            "commit": sha[:10],
            "subject": git("log", "-1", "--format=%s", sha, cwd=cwd),
            "paths": sorted(
                git("diff-tree", "--no-commit-id", "--name-only", "-r", sha, cwd=cwd)
                .splitlines()
            ),
        }
        for sha in shas
    ]


def final_diff(base, tip, cwd=REPO_ROOT):
    return sorted(git("diff", "--name-only", base, tip, cwd=cwd).splitlines())


def shared_mismatches(tip, changed, against="HEAD", cwd=REPO_ROOT):
    """Shared paths the branch changed whose content differs from ``against``."""
    differ = []
    for path in sorted(SHARED_BRANCH_PATHS & set(changed)):
        try:
            same = git("show", f"{tip}:{path}", binary=True, cwd=cwd) == git(
                "show", f"{against}:{path}", binary=True, cwd=cwd
            )
        except GitError:
            same = False
        if not same:
            differ.append(path)
    return differ


def demo_in_tree(commit):
    """Extract ``commit`` and run its own demo.py. Returns (exit code, document)."""
    archive = git("archive", "--format=tar", commit, binary=True)
    with tempfile.TemporaryDirectory(prefix="fix-branch-") as folder:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(folder, filter="data")
        completed = subprocess.run(
            [sys.executable, "demo.py", "--json", "--check"],
            cwd=folder, capture_output=True, text=True, encoding="utf-8",
        )
    try:
        return completed.returncode, json.loads(completed.stdout)
    except ValueError:
        raise GitError(
            f"demo.py at {commit[:10]} did not print JSON: {completed.stderr.strip()[:400]}"
        ) from None


def tests_in_tree(commit):
    """Extract ``commit`` and run its own test suite. Returns the summary."""
    archive = git("archive", "--format=tar", commit, binary=True)
    with tempfile.TemporaryDirectory(prefix="fix-branch-") as folder:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(folder, filter="data")
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
            cwd=folder, capture_output=True, text=True, encoding="utf-8",
        )
    lines = [line for line in completed.stdout.strip().splitlines() if line.strip()]
    return {
        "exit_code": completed.returncode,
        "summary": lines[-1].strip("= ") if lines else "no output",
    }


def exploited_on_fixed(document):
    return sorted(
        row["id"] for row in document["results"] if row["fixed"]["succeeded"]
    )


def evaluate(finding, facts, all_ids):
    """Pure check of one branch's facts. Returns a list of problems."""
    if facts["commit"] is None:
        return [
            f"branch {finding.branch} not found locally or on origin "
            f"(push it; see {PUBLISH_DOC})"
        ]
    problems = []
    if facts["merge_count"]:
        problems.append("the branch must contain no merge commits")
    if not facts["branched_from_baseline"]:
        problems.append(f"the branch must start from {BASELINE_BRANCH}")
    commits = facts["commits"]
    bad = [c["subject"] for c in commits if not c["subject"].startswith(f"fix({finding.id})")]
    if bad:
        problems.append(
            f"every commit subject must start with fix({finding.id}); got {bad}"
        )
    allowed = finding.fix_paths | SHARED_BRANCH_PATHS
    for entry in commits:
        paths = set(entry["paths"])
        outside = sorted(paths - allowed)
        if outside:
            problems.append(
                f"commit {entry['commit']} changes paths outside this finding: {outside}"
            )
        if paths & SHARED_BRANCH_PATHS and paths - SHARED_BRANCH_PATHS:
            problems.append(
                f"commit {entry['commit']} mixes a shared file with this finding's paths"
            )
    if facts["shared_mismatch"]:
        problems.append(f"shared files must match main exactly: {facts['shared_mismatch']}")
    changed = set(facts["files_changed"]) - SHARED_BRANCH_PATHS
    if changed != finding.fix_paths:
        extra = sorted(changed - finding.fix_paths)
        missing = sorted(finding.fix_paths - changed)
        problems.append(
            f"must change exactly this finding's paths; extra: {extra}, missing: {missing}"
        )
    if facts["demo_exit"] != 0:
        problems.append("demo.py exits non-zero on this branch")
    if facts["before"] != all_ids:
        problems.append(f"before the fix every exploit must work on fixed/; got {facts['before']}")
    expected_after = [fid for fid in all_ids if fid != finding.id]
    if facts["after"] != expected_after:
        problems.append(
            f"after the fix only {finding.id} may be refused; still exploited: {facts['after']}"
        )
    if not facts["pr_draft_on_branch"]:
        problems.append(f"{finding.pr_draft} is missing from the branch")
    if not facts["merged"]:
        problems.append("the branch is not merged into the current HEAD")
    return problems


def verify(run_tests=False):
    """Core function behind ``scripts/check_fix_branches.py``."""
    all_ids = [finding.id for finding in FINDINGS]
    head = git("rev-parse", "HEAD")
    baseline_ref = resolve_branch(BASELINE_BRANCH)
    demo_cache = {}

    def demo(commit):
        if commit not in demo_cache:
            demo_cache[commit] = demo_in_tree(commit)
        return demo_cache[commit]

    baseline_before = (
        exploited_on_fixed(demo(baseline_ref)[1]) if baseline_ref else []
    )
    branches = []
    for finding in FINDINGS:
        commit = resolve_branch(finding.branch)
        facts = {"commit": commit}
        if commit is not None and baseline_ref is not None:
            rng = f"{baseline_ref}..{commit}"
            exit_code, after = demo(commit)
            changed = final_diff(baseline_ref, commit)
            facts.update(
                subject=git("log", "-1", "--format=%s", commit),
                commits=branch_commits(baseline_ref, commit),
                merge_count=len(git("rev-list", "--merges", rng).splitlines()),
                branched_from_baseline=is_ancestor(baseline_ref, commit),
                files_changed=changed,
                shared_mismatch=shared_mismatches(commit, changed),
                demo_exit=exit_code,
                before=baseline_before,
                after=exploited_on_fixed(after),
                pr_draft_on_branch=finding.pr_draft
                in git("ls-tree", "-r", "--name-only", commit).splitlines(),
                merged=is_ancestor(commit, head),
            )
        elif commit is not None:
            facts["commit"] = None  # cannot judge a branch without the baseline
        entry = {
            "id": finding.id,
            "branch": finding.branch,
            "pr_title": finding.pr_title,
            "pr_draft": finding.pr_draft,
            "commit": commit[:10] if commit else None,
            "subject": facts.get("subject"),
            "commits": facts.get("commits", []),
            "files_changed": facts.get("files_changed", []),
            "exploits_working_on_fixed_before": facts.get("before", []),
            "exploits_working_on_fixed_after": facts.get("after", []),
            "problems": evaluate(finding, facts, all_ids),
        }
        if run_tests and commit is not None:
            entry["tests"] = tests_in_tree(commit)
            if entry["tests"]["exit_code"] != 0:
                entry["problems"].append("the test suite fails on this branch")
        branches.append(entry)

    baseline_problems = []
    if baseline_ref is None:
        baseline_problems.append(
            f"branch {BASELINE_BRANCH} not found locally or on origin"
        )
    baseline = {
        "branch": BASELINE_BRANCH,
        "commit": baseline_ref[:10] if baseline_ref else None,
        "problems": baseline_problems,
    }
    if run_tests and baseline_ref:
        baseline["tests"] = tests_in_tree(baseline_ref)
        if baseline["tests"]["exit_code"] != 0:
            baseline_problems.append("the test suite fails on the baseline")

    ok = sum(not entry["problems"] for entry in branches)
    return {
        "summary": {
            "findings": len(FINDINGS),
            "branches_ready": ok,
            "passed": ok == len(FINDINGS) and not baseline_problems,
        },
        "baseline": baseline,
        "branches": branches,
    }


def without_test_runs(document):
    """The committed report leaves out test runs: counts vary with the tools
    installed (scanner tests skip without gitleaks and Trivy)."""
    clean = json.loads(json.dumps(document))
    clean["baseline"].pop("tests", None)
    for entry in clean["branches"]:
        entry.pop("tests", None)
    return clean


def publish_commands(remote="origin"):
    """The commands the owner runs after creating the GitHub repository."""
    names = " ".join(finding.branch for finding in FINDINGS)
    lines = [f"git push -u {remote} main {BASELINE_BRANCH} {names}"]
    for finding in FINDINGS:
        lines.append(
            f'gh pr create --base {BASELINE_BRANCH} --head {finding.branch} '
            f'--title "{finding.pr_title}" --body-file {finding.pr_draft}'
        )
    return lines


def _status(entry):
    return "ready" if not entry["problems"] else "PROBLEM"


def summary_line(document):
    summary = document["summary"]
    return (
        f"{summary['branches_ready']} of {summary['findings']} fix branches are "
        f"ready to open as pull requests against {document['baseline']['branch']} "
        f"({document['baseline']['commit']})."
    )


def commits_line(document):
    counts = ", ".join(
        f"{entry['id']} {len(entry.get('commits', []))}" for entry in document["branches"]
    )
    return (
        f"Commits per fix branch: {counts}. Each commit is checked on its own "
        "(see reports/fix-branches.md)."
    )


def _problem_lines(document):
    lines = [f"baseline: {problem}" for problem in document["baseline"]["problems"]]
    for entry in document["branches"]:
        lines += [f"{entry['branch']}: {problem}" for problem in entry["problems"]]
    return lines


def to_text(document):
    headers = ["ID", "Branch", "Tip", "Commits", "Refused after fix",
               "Still exploitable", "Status"]
    all_ids = [entry["id"] for entry in document["branches"]]
    rows = []
    for entry in document["branches"]:
        after = entry["exploits_working_on_fixed_after"]
        refused = [fid for fid in all_ids if fid not in after] if entry["commit"] else []
        rows.append(
            [entry["id"], entry["branch"], entry["commit"] or "missing",
             str(len(entry.get("commits", []))), ", ".join(refused) or "-",
             str(len(after)), _status(entry)]
        )
    lines = [text_table(headers, rows), ""]
    tested = [entry for entry in document["branches"] if "tests" in entry]
    if "tests" in document["baseline"]:
        lines.append(f"tests on {document['baseline']['branch']}: "
                     f"{document['baseline']['tests']['summary']}")
    lines += [f"tests on {entry['branch']}: {entry['tests']['summary']}" for entry in tested]
    lines += [f"PROBLEM {line}" for line in _problem_lines(document)]
    lines.append(summary_line(document))
    return "\n".join(lines)


def to_markdown(document):
    all_ids = [entry["id"] for entry in document["branches"]]
    rows = []
    commit_rows = []
    for entry in document["branches"]:
        after = entry["exploits_working_on_fixed_after"]
        refused = [fid for fid in all_ids if fid not in after]
        for item in entry.get("commits", []):
            commit_rows.append(
                [f"`{entry['branch']}`", f"`{item['commit']}`", item["subject"],
                 ", ".join(f"`{path}`" for path in item["paths"])]
            )
        rows.append(
            [
                entry["id"],
                f"`{entry['branch']}`",
                f"`{entry['commit']}`",
                str(len(entry.get("commits", []))),
                f"{len(entry['exploits_working_on_fixed_before'])} of {len(all_ids)}",
                ", ".join(refused) or "none",
                ", ".join(after) or "none",
                f"`{entry['pr_draft']}`",
                _status(entry),
            ]
        )
    return "\n".join(
        [
            "# Fix branches",
            "",
            "Generated by `python scripts/check_fix_branches.py`. Do not edit by hand.",
            "",
            summary_line(document),
            "",
            commits_line(document),
            "",
            "Each branch is one or more commits on top of the baseline. Every commit",
            "is checked on its own, not only the branch's final diff: it may change",
            "only that finding's paths, or only the shared PR-text test, which must",
            "then match `main` exactly. The exploit columns come from running the",
            "branch tip's own `demo.py` in a clean extract.",
            "",
            markdown_table(
                ["ID", "Branch", "Tip", "Commits", "Exploits working on `fixed/` before",
                 "Refused after", "Still working after", "PR text", "Status"],
                rows,
            ),
            "",
            "## Every commit on every fix branch",
            "",
            markdown_table(["Branch", "Commit", "Subject", "Paths it changes"], commit_rows),
            "",
            *[f"- PROBLEM {line}" for line in _problem_lines(document)],
            "",
        ]
    ).rstrip("\n") + "\n"


def to_json(document):
    return json.dumps(document, indent=2) + "\n"


def report_files(document, reports_dir):
    clean = without_test_runs(document)
    return {
        reports_dir / "fix-branches.json": to_json(clean),
        reports_dir / "fix-branches.md": to_markdown(clean),
    }
