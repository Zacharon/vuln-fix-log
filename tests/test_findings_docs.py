"""Every fixed finding has a write-up, regression tests and PR text.

A finding whose fix is still pending on this branch must have none of them,
so they can only arrive together with the fix.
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


def _paths(finding):
    return [REPO_ROOT / finding.writeup, REPO_ROOT / finding.pr_draft,
            REPO_ROOT / finding.regression_tests]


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
def test_pr_text_has_every_section_and_says_who_wrote_it(finding):
    if finding.id in PENDING_FIXES:
        pytest.skip("fix pending on this branch")
    text = read_text(REPO_ROOT / finding.pr_draft)
    positions = [text.find(section) for section in PR_SECTIONS]
    assert -1 not in positions and positions == sorted(positions)
    assert finding.id in text and finding.cwe in text
    assert finding.writeup in text
    assert "AI agent" in text and "planted" in text
    # A review-status field the owner can move from pending to completed
    # without breaking CI, or the legacy pending wording on a fix branch.
    status = re.search(r"Review status:\s*(pending|completed)\b", text, re.I)
    assert status or "No person has reviewed" in text, (
        "PR draft must carry a 'Review status: pending|completed' line"
    )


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
