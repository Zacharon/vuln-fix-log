"""Every finding must keep its fix branch and its pull request text.

The pure checks run everywhere. The checks that read this repository's git
history run only on the finished tree (main) inside a clone: they need the
branches to exist. The change-then-revert control builds its own throwaway
repository, so it runs everywhere git is installed.
"""

import shutil
import subprocess

import pytest

from harness import branches
from harness.registry import FINDINGS
from harness.textio import REPO_ROOT, read_text, stale_files

from .conftest import needs_finished_tree

ALL_IDS = [finding.id for finding in FINDINGS]
FIRST = FINDINGS[0]
SHARED = sorted(branches.SHARED_BRANCH_PATHS)


def commit(paths, subject=None, finding=FIRST):
    return {
        "commit": "c0ffee0000",
        "subject": subject or f"fix({finding.id}): example",
        "paths": sorted(paths),
    }


def good_facts(finding=FIRST):
    return {
        "commit": "0" * 40,
        "merge_count": 0,
        "branched_from_baseline": True,
        "commits": [
            commit(finding.fix_paths, finding=finding),
            commit(SHARED, f"fix({finding.id}): align the shared PR-text test", finding),
        ],
        "files_changed": sorted(finding.fix_paths | set(SHARED)),
        "shared_mismatch": [],
        "demo_exit": 0,
        "before": list(ALL_IDS),
        "after": [fid for fid in ALL_IDS if fid != finding.id],
        "pr_draft_on_branch": True,
        "merged": True,
    }


def test_a_correct_branch_has_no_problems():
    assert branches.evaluate(FIRST, good_facts(), ALL_IDS) == []


def test_a_branch_without_the_shared_commit_is_also_fine():
    facts = {**good_facts(), "commits": good_facts()["commits"][:1],
             "files_changed": sorted(FIRST.fix_paths)}
    assert branches.evaluate(FIRST, facts, ALL_IDS) == []


FIX = sorted(FIRST.fix_paths)


@pytest.mark.parametrize(
    "change, expected",
    [
        ({"commit": None}, "not found"),
        ({"merge_count": 1}, "no merge commits"),
        ({"branched_from_baseline": False}, "must start from"),
        ({"commits": [commit(FIX, "tidy up")]}, "every commit subject must start with"),
        (
            {"commits": [commit(FIX), commit(["README.md"]), commit(["README.md"])]},
            "changes paths outside this finding: ['README.md']",
        ),
        ({"commits": [commit(FIX + SHARED)]}, "mixes a shared file"),
        ({"shared_mismatch": SHARED}, "must match main exactly"),
        ({"files_changed": FIX + ["README.md"]}, "extra: ['README.md']"),
        ({"files_changed": [f"fixed/{FIRST.module}.py"]}, "missing:"),
        ({"demo_exit": 1}, "exits non-zero"),
        ({"before": ALL_IDS[1:]}, "before the fix"),
        ({"after": list(ALL_IDS)}, "may be refused"),
        ({"after": ALL_IDS[2:]}, "may be refused"),
        ({"pr_draft_on_branch": False}, "missing from the branch"),
        ({"merged": False}, "not merged"),
    ],
    ids=[
        "missing", "merge", "not-from-baseline", "bad-subject", "change-then-revert",
        "mixed-shared-commit", "shared-differs-from-main", "extra-path",
        "missing-path", "demo-fails", "baseline-not-vulnerable", "nothing-refused",
        "too-much-refused", "no-pr-text", "not-merged",
    ],
)
def test_negative_control_each_way_a_branch_can_be_wrong_is_reported(change, expected):
    facts = {**good_facts(), **change}
    problems = branches.evaluate(FIRST, facts, ALL_IDS)
    assert any(expected in problem for problem in problems), problems


def _git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=fixture", "-c", "user.email=", *args],
        cwd=cwd, check=True, capture_output=True,
    )


def _write(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_negative_control_a_change_and_its_revert_is_rejected_on_a_real_branch(tmp_path):
    """A real git branch whose final diff looks clean, but whose history
    smuggles an unrelated change in and reverts it. The final-diff check alone
    would pass it; the per-commit check must not."""
    finding = FIRST
    _git(tmp_path, "init", "-q")
    _write(tmp_path, "README.md", "base\n")
    _write(tmp_path, f"fixed/{finding.module}.py", "vulnerable\n")
    _write(tmp_path, finding.pending_marker, "pending\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "baseline")
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path,
                          capture_output=True, text=True, check=True).stdout.strip()

    _write(tmp_path, f"fixed/{finding.module}.py", "fixed\n")
    (tmp_path / finding.pending_marker).unlink()
    for path in (finding.regression_tests, finding.writeup, finding.pr_draft):
        _write(tmp_path, path, "new\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", f"fix({finding.id}): the fix")
    _write(tmp_path, "README.md", "smuggled\n")
    _git(tmp_path, "commit", "-q", "-am", f"fix({finding.id}): tidy")
    _write(tmp_path, "README.md", "base\n")
    _git(tmp_path, "commit", "-q", "-am", f"fix({finding.id}): undo tidy")

    commits = branches.branch_commits(base, "HEAD", cwd=tmp_path)
    final = branches.final_diff(base, "HEAD", cwd=tmp_path)
    assert final == sorted(finding.fix_paths), "the final diff alone looks clean"
    assert [c["paths"] for c in commits[1:]] == [["README.md"], ["README.md"]]

    facts = {**good_facts(), "commits": commits, "files_changed": final}
    problems = branches.evaluate(finding, facts, ALL_IDS)
    assert sum("outside this finding: ['README.md']" in p for p in problems) == 2, problems

    clean = {**facts, "commits": commits[:1]}
    assert branches.evaluate(finding, clean, ALL_IDS) == []


def test_branch_names_and_pr_texts_are_distinct_per_finding():
    assert len({finding.branch for finding in FINDINGS}) == len(FINDINGS)
    assert len({finding.pr_draft for finding in FINDINGS}) == len(FINDINGS)
    for finding in FINDINGS:
        assert finding.branch.startswith(f"fix/{finding.number}-")


def test_publish_commands_name_every_branch_and_pr_text():
    commands = branches.publish_commands()
    assert commands[0].startswith("git push -u origin main vulnerable-baseline fix/01-")
    assert len(commands) == 1 + len(FINDINGS)
    for finding, command in zip(FINDINGS, commands[1:]):
        assert finding.branch in commands[0]
        assert f"--head {finding.branch} " in command
        assert f"--body-file {finding.pr_draft}" in command
        assert "--base vulnerable-baseline" in command


@needs_finished_tree
def test_publish_doc_lists_exactly_the_generated_commands():
    doc = read_text(REPO_ROOT / branches.PUBLISH_DOC)
    for command in branches.publish_commands():
        assert command in doc, f"{branches.PUBLISH_DOC} is missing: {command}"


@pytest.fixture(scope="module")
def verified():
    if not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git clone (for example a source archive); no branches to check")
    return branches.verify()


@needs_finished_tree
def test_every_finding_has_a_branch_that_fixes_exactly_that_flaw(verified):
    assert verified["summary"]["passed"], branches.to_text(verified)
    assert verified["summary"]["branches_ready"] == len(FINDINGS)


@needs_finished_tree
def test_committed_fix_branch_report_is_current(verified):
    assert stale_files(branches.report_files(verified, REPO_ROOT / "reports")) == []
