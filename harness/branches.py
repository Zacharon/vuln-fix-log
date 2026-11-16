"""Check that every finding has a fix branch that can be opened as a PR.

Layout this verifies:

- ``vulnerable-baseline``: the commit where fixed/ is still a copy of
  vulnerable/ and all six fixes are pending.
- ``fix/NN-slug``: one branch per finding, exactly one commit on top of the
  baseline, touching only that finding's five paths (see Finding.fix_paths).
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


class GitError(Exception):
    """git is missing, or this is not a clone with the expected history."""


def git(*args, binary=False):
    try:
        completed = subprocess.run(
            ["git", *args], cwd=REPO_ROOT, capture_output=True, check=False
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
    bad = [s for s in facts["subjects"] if not s.startswith(f"fix({finding.id})")]
    if bad:
        problems.append(
            f"every commit subject must start with fix({finding.id}); got {bad}"
        )
    changed = set(facts["files_changed"])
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
            facts.update(
                subject=git("log", "-1", "--format=%s", commit),
                subjects=git("log", "--format=%s", rng).splitlines(),
                merge_count=len(git("rev-list", "--merges", rng).splitlines()),
                branched_from_baseline=is_ancestor(baseline_ref, commit),
                files_changed=sorted(
                    git("diff", "--name-only", baseline_ref, commit).splitlines()
                ),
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


def _problem_lines(document):
    lines = [f"baseline: {problem}" for problem in document["baseline"]["problems"]]
    for entry in document["branches"]:
        lines += [f"{entry['branch']}: {problem}" for problem in entry["problems"]]
    return lines


def to_text(document):
    headers = ["ID", "Branch", "Commit", "Refused after fix", "Still exploitable", "Status"]
    all_ids = [entry["id"] for entry in document["branches"]]
    rows = []
    for entry in document["branches"]:
        after = entry["exploits_working_on_fixed_after"]
        refused = [fid for fid in all_ids if fid not in after] if entry["commit"] else []
        rows.append(
            [entry["id"], entry["branch"], entry["commit"] or "missing",
             ", ".join(refused) or "-", str(len(after)), _status(entry)]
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
    for entry in document["branches"]:
        after = entry["exploits_working_on_fixed_after"]
        refused = [fid for fid in all_ids if fid not in after]
        rows.append(
            [
                entry["id"],
                f"`{entry['branch']}`",
                f"`{entry['commit']}`",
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
            "Each branch is one commit on top of the baseline. The exploit columns",
            "come from running that commit's own `demo.py` in a clean extract.",
            "",
            markdown_table(
                ["ID", "Branch", "Commit", "Exploits working on `fixed/` before",
                 "Refused after", "Still working after", "PR text", "Status"],
                rows,
            ),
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
