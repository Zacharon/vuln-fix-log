"""The scanner gate and its negative controls.

Gate: fixed/ must have no scanner findings (apart from the files of fixes
still pending on this branch). A gate that only ever passes proves nothing,
so each scanner is also shown reporting something:

- Bandit and gitleaks must report findings in vulnerable/.
- Trivy reports nothing in either tree, so it is shown flagging a
  provider-shaped token generated at run time.

Bandit is a Python package and always runs. gitleaks and Trivy are separate
binaries: without them those tests skip, and with REQUIRE_SCANNERS=1 (set in
CI) a missing binary is a failure instead.
"""

import pytest

from harness import scan
from harness.registry import FINDINGS, PENDING_FIXES
from harness.textio import REPO_ROOT, stale_files

from .conftest import needs_finished_tree


def bandit_findings(tree):
    return scan.attribute(scan.run_bandit(tree), tree)


def test_bandit_reports_nothing_unexpected_in_fixed():
    assert scan.unexpected_in_fixed(bandit_findings("fixed")) == []


def test_negative_control_gate_fails_on_the_vulnerable_tree():
    """Feed the gate the vulnerable tree's findings: it must reject them."""
    findings = bandit_findings("vulnerable")
    rejected = scan.unexpected_in_fixed(findings, pending=frozenset())
    assert {item["rule"] for item in rejected} >= {"B324", "B602", "B608"}


def test_bandit_flags_exactly_these_planted_flaws():
    flagged = {item["flaw"] for item in bandit_findings("vulnerable")}
    assert flagged == {"F-01", "F-04", "F-06"}


def test_gitleaks_flags_the_planted_key_and_only_that(scanners):
    findings = scan.attribute(scan.run_gitleaks(scanners["gitleaks"], "vulnerable"), "vulnerable")
    assert [(item["file"], item["rule"], item["flaw"]) for item in findings] == [
        ("vulnerable/webhooks.py", "generic-api-key", "F-02")
    ]


def test_gitleaks_reports_nothing_unexpected_in_fixed(scanners):
    findings = scan.attribute(scan.run_gitleaks(scanners["gitleaks"], "fixed"), "fixed")
    assert scan.unexpected_in_fixed(findings) == []


def test_trivy_secret_scan_misses_the_planted_key(scanners):
    """Observed result, pinned so a change in Trivy's rules gets noticed."""
    assert scan.run_trivy(scanners["trivy"], "vulnerable") == []


def test_negative_control_secret_scanners_fire_on_a_provider_shaped_token(scanners):
    control = scan.secret_scanner_control(scanners)
    assert control["gitleaks_flagged"] and control["trivy_flagged"]


def test_full_comparison_gate_passes_and_no_scanner_sees_the_logic_flaws(comparison):
    document = comparison
    assert document["gate"]["passed"], scan.gate_line(document)
    assert document["summary"]["flaws"] == len(FINDINGS)
    assert document["summary"]["unattributed"] == 0
    assert document["summary"]["missed_by_every_scanner"] == ["F-03", "F-05"]
    if not PENDING_FIXES:
        assert document["summary"]["findings_in_fixed"] == 0


@needs_finished_tree
def test_committed_scanner_report_is_current(comparison):
    assert stale_files(scan.report_files(comparison, REPO_ROOT / "reports")) == []


def test_missing_scanner_gives_an_actionable_error():
    with pytest.raises(scan.ToolError, match="GITLEAKS_BIN"):
        scan.resolve_tool("gitleaks", override="definitely-not-installed-anywhere")


def test_every_flaw_has_its_own_module():
    """Findings are matched to flaws by file, so no two flaws may share one."""
    modules = [finding.module for finding in FINDINGS]
    assert len(set(modules)) == len(modules)
    for finding in FINDINGS:
        for tree in ("vulnerable", "fixed"):
            assert (REPO_ROOT / tree / f"{finding.module}.py").is_file()
