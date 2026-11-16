"""demo.py, its exit code, and the freshness of the committed reports."""

import json

import pytest

import demo
from harness import readme, runner
from harness.registry import FINDINGS, PENDING_FIXES
from harness.textio import REPO_ROOT, stale_files, write_text

from .conftest import needs_finished_tree


def test_demo_json_output_is_json_and_matches_expectations(capsys):
    status = demo.main(["--json", "--check"])
    document = json.loads(capsys.readouterr().out)
    assert status == 0
    assert document["summary"]["findings"] == len(FINDINGS)
    assert document["summary"]["exploited_on_vulnerable"] == len(FINDINGS)
    assert document["summary"]["refused_on_fixed"] == len(FINDINGS) - len(PENDING_FIXES)


def test_demo_table_lists_every_finding(capsys):
    assert demo.main(["--check"]) == 0
    out = capsys.readouterr().out
    for finding in FINDINGS:
        assert finding.id in out and finding.cwe in out


def test_negative_control_demo_exits_1_when_an_exploit_gets_through(monkeypatch, capsys):
    """Pretend one outcome is the opposite of what this branch expects."""
    real = runner.run_exploit

    def flipped(finding, variant_name):
        outcome = real(finding, variant_name)
        if finding.id == "F-03" and variant_name == "fixed":
            outcome["succeeded"] = not outcome["succeeded"]
        return outcome

    monkeypatch.setattr(runner, "run_exploit", flipped)
    assert demo.main(["--check"]) == 1
    assert "UNEXPECTED RESULT" in capsys.readouterr().out


@needs_finished_tree
def test_committed_exploit_report_is_current():
    document = runner.run_all()
    assert stale_files(runner.report_files(document, REPO_ROOT / "reports")) == []


def test_negative_control_a_stale_report_is_detected(tmp_path):
    document = runner.run_all()
    files = runner.report_files(document, tmp_path)
    for path, text in files.items():
        write_text(path, text)
    assert stale_files(files) == []
    edited = next(iter(files))
    write_text(edited, files[edited].replace("EXPLOITED", "refused").replace("true", "false"))
    assert stale_files(files) == [edited]
    assert stale_files({tmp_path / "missing.md": "x"}) == [tmp_path / "missing.md"]


@needs_finished_tree
def test_readme_table_is_current():
    assert stale_files(readme.report_files()) == []


def test_negative_control_readme_without_markers_is_an_error():
    with pytest.raises(readme.ReadmeError, match="markers"):
        readme.render("# A README with no generated block")
