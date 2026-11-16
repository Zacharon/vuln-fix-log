"""Every fixed finding has a write-up, regression tests and PR text.

A finding whose fix is still pending on this branch must have none of them,
so they can only arrive together with the fix.

This file is shared: main and every fix branch carry the same copy, and
scripts/check_fix_branches.py requires them to match byte for byte.
"""

import importlib
import re

import pytest

from harness.registry import FINDINGS, PENDING_FIXES
from harness.textio import REPO_ROOT, read_text

WRITEUP_SECTIONS = [
    "## Where it is",
    "## How it was found",
    "## Exploit",
    "## Impact in this app",
    "## The fix",
    "## What the fix does not cover",
    "## Regression test",
]
PR_SECTIONS = [
    "## Finding",
    "## Proof of exploit",
    "## The fix",
    "## How it was verified",
    "## What this does not cover",
    "## Who did this",
]
BY_ID = pytest.mark.parametrize("finding", FINDINGS, ids=lambda finding: finding.id)

# The pending sentence lives only on the review-status line, so recording a
# review replaces exactly one line and leaves the disclosure alone.
PENDING_SENTENCE = "No person has reviewed this change yet."
STATUS = re.compile(r"Review status: (pending|completed)\.(.*)")
# The edit docs/pull-requests/README.md tells the owner to make. The three
# placeholders must be filled in.
COMPLETED_TEMPLATE = (
    "Review status: completed. Reviewed by <name> on <YYYY-MM-DD>: <what you checked>."
)
FILLED_EXAMPLE = (
    "Review status: completed. Reviewed by Example Reviewer on 2026-11-20: "
    "read the diff and reran the exploit test."
)


def review_status_problems(text):
    """Problems with a PR text's review-status line. Empty when it is valid."""
    lines = [line for line in text.splitlines() if line.startswith("Review status:")]
    if len(lines) != 1:
        return [f"expected exactly one 'Review status:' line, found {len(lines)}"]
    match = STATUS.fullmatch(lines[0].rstrip())
    if not match:
        return [f"invalid review status {lines[0]!r}; use pending or completed"]
    status, rest = match.groups()
    if status == "pending":
        if PENDING_SENTENCE not in rest:
            return [f"a pending status must say: {PENDING_SENTENCE}"]
        return []
    problems = []
    if "No person has reviewed" in text:
        problems.append("status is completed but the pending sentence is still there")
    if "<" in rest or ">" in rest:
        problems.append("fill in the placeholders in the completed status")
    if not re.search(r"Reviewed by \S.* on \d{4}-\d{2}-\d{2}: \S", rest):
        problems.append("a completed status must say who reviewed it, when, and what")
    return problems


def record_review(text, line=FILLED_EXAMPLE):
    """Apply the documented edit: replace the one review-status line."""
    return re.sub(r"^Review status:.*$", line, text, count=1, flags=re.M)


def _paths(finding):
    return [REPO_ROOT / finding.writeup, REPO_ROOT / finding.pr_draft,
            REPO_ROOT / finding.regression_tests]


def _landed_pr_text(finding):
    if finding.id in PENDING_FIXES:
        pytest.skip("fix pending on this branch")
    return read_text(REPO_ROOT / finding.pr_draft)


@BY_ID
def test_fix_documents_exist_exactly_when_the_fix_has_landed(finding):
    expected = finding.id not in PENDING_FIXES
    for path in _paths(finding):
        assert path.is_file() is expected, path.name
    assert (REPO_ROOT / finding.pending_marker).exists() is not expected


@BY_ID
def test_writeup_follows_the_template(finding):
    if finding.id in PENDING_FIXES:
        pytest.skip("fix pending on this branch")
    text = read_text(REPO_ROOT / finding.writeup)
    assert text.startswith(f"# {finding.id}: {finding.title}\n")
    positions = [text.find(section) for section in WRITEUP_SECTIONS]
    assert -1 not in positions and positions == sorted(positions)
    assert f"{finding.cwe}: {finding.cwe_name}" in text
    assert f"{finding.module}.py" in text and finding.symbol in text
    assert f"test_exploit[{finding.id}-fixed]" in text
    assert finding.regression_tests in text


@BY_ID
def test_pr_text_has_every_section_a_valid_review_status_and_the_disclosure(finding):
    text = _landed_pr_text(finding)
    positions = [text.find(section) for section in PR_SECTIONS]
    assert -1 not in positions and positions == sorted(positions)
    assert finding.id in text and finding.cwe in text
    assert finding.writeup in text
    assert "AI agent" in text and "planted" in text
    assert review_status_problems(text) == []


@BY_ID
def test_the_documented_review_edit_passes_and_keeps_the_disclosure(finding):
    edited = record_review(_landed_pr_text(finding))
    assert review_status_problems(edited) == []
    assert "No person has reviewed" not in edited
    assert "AI agent" in edited and "planted" in edited


SAMPLE = (
    "## Who did this\n\nAn AI agent planted it.\n\n"
    "Review status: pending. No person has reviewed this change yet.\n"
)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(SAMPLE.replace("Review status: pending. No person has reviewed this change yet.\n", ""), id="missing"),
        pytest.param(SAMPLE.replace("pending.", "done."), id="invalid-value"),
        pytest.param(SAMPLE.replace("pending.", "Pending."), id="wrong-case"),
        pytest.param(SAMPLE + "Review status: pending. No person has reviewed this change yet.\n", id="two-lines"),
        pytest.param(SAMPLE.replace(" No person has reviewed this change yet.", ""), id="pending-without-sentence"),
        pytest.param(record_review(SAMPLE, COMPLETED_TEMPLATE), id="completed-placeholders-left"),
        pytest.param(record_review(SAMPLE) + "\nNo person has reviewed this change yet.\n", id="completed-pending-prose-left"),
        pytest.param(record_review(SAMPLE, "Review status: completed. Looks fine."), id="completed-without-who"),
    ],
)
def test_negative_control_a_bad_review_status_is_rejected(text):
    assert review_status_problems(text) != []


def test_the_sample_and_the_documented_edit_are_valid():
    """The negative controls above start from a valid text."""
    assert review_status_problems(SAMPLE) == []
    assert review_status_problems(record_review(SAMPLE)) == []


def test_publish_doc_gives_the_same_review_template():
    doc = REPO_ROOT / "docs" / "pull-requests" / "README.md"
    if not doc.is_file():
        pytest.skip("docs/pull-requests/README.md exists only on main")
    assert COMPLETED_TEMPLATE in read_text(doc)


def test_registry_is_consistent():
    assert [finding.id for finding in FINDINGS] == [
        f"F-{number:02d}" for number in range(1, len(FINDINGS) + 1)
    ]
    assert PENDING_FIXES <= {finding.id for finding in FINDINGS}
    for finding in FINDINGS:
        assert callable(importlib.import_module(f"exploits.{finding.exploit_module}").run)
        source = read_text(REPO_ROOT / "vulnerable" / f"{finding.module}.py")
        assert finding.symbol in source
        assert f"# {finding.id}:" in source, "the flaw is marked where it lives"
