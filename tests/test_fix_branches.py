"""Every finding must keep its fix branch and its pull request text.

The pure checks run everywhere. The checks that read git run only on the
finished tree (main) inside a clone: they need the branches to exist.
"""

import pytest

from harness import branches
from harness.registry import FINDINGS
from harness.textio import REPO_ROOT, read_text, stale_files

from .conftest import needs_finished_tree

ALL_IDS = [finding.id for finding in FINDINGS]
FIRST = FINDINGS[0]


def good_facts(finding=FIRST):
    return {
        "commit": "0" * 40,
        "merge_count": 0,
        "branched_from_baseline": True,
        "subjects": [f"fix({finding.id}): example", f"fix({finding.id}): follow-up"],
        "files_changed": sorted(finding.fix_paths),
        "demo_exit": 0,
        "before": list(ALL_IDS),
        "after": [fid for fid in ALL_IDS if fid != finding.id],
        "pr_draft_on_branch": True,
        "merged": True,
    }


def test_a_correct_branch_has_no_problems():
    assert branches.evaluate(FIRST, good_facts(), ALL_IDS) == []


@pytest.mark.parametrize(
    "change, expected",
    [
        ({"commit": None}, "not found"),
        ({"merge_count": 1}, "no merge commits"),
        ({"branched_from_baseline": False}, "must start from"),
        ({"subjects": ["tidy up"]}, "every commit subject must start with"),
        ({"subjects": [f"fix({FIRST.id}): ok", "stray"]}, "every commit subject"),
        ({"files_changed": sorted(FIRST.fix_paths) + ["README.md"]}, "extra: ['README.md']"),
        ({"files_changed": [f"fixed/{FIRST.module}.py"]}, "missing:"),
        ({"demo_exit": 1}, "exits non-zero"),
        ({"before": ALL_IDS[1:]}, "before the fix"),
        ({"after": list(ALL_IDS)}, "may be refused"),
        ({"after": ALL_IDS[2:]}, "may be refused"),
        ({"pr_draft_on_branch": False}, "missing from the branch"),
        ({"merged": False}, "not merged"),
    ],
)
def test_negative_control_each_way_a_branch_can_be_wrong_is_reported(change, expected):
    facts = {**good_facts(), **change}
    problems = branches.evaluate(FIRST, facts, ALL_IDS)
    assert any(expected in problem for problem in problems), problems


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
