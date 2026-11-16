"""Run Bandit, gitleaks and Trivy over both variants and compare.

The question this answers: which planted flaws does each scanner report in
``vulnerable/``, and what does it report once they are fixed? A flaw no
scanner reports is still a flaw. The exploit tests are what prove that.

Gate: ``fixed/`` must have no scanner finding at all, apart from findings in
the file of a flaw whose fix is still pending (see registry.PENDING_FIXES).
"""

import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
from pathlib import Path

from .registry import FINDINGS, PENDING_FIXES
from .sandbox import VARIANTS
from .textio import REPO_ROOT, markdown_table, text_table

TOOLS = ("bandit", "gitleaks", "trivy")
# Environment variables that override the binary found on PATH.
TOOL_ENV = {"gitleaks": "GITLEAKS_BIN", "trivy": "TRIVY_BIN"}

COMMANDS = {
    "bandit": "python -m bandit -r <tree> -f json -q",
    "gitleaks": (
        "gitleaks dir <tree> --no-banner --redact --report-format json "
        "--report-path - --log-level error --exit-code 0"
    ),
    "trivy": "trivy fs --scanners secret --format json --quiet --skip-version-check <tree>",
}


class ToolError(Exception):
    """A scanner is missing or did not produce usable output."""


def resolve_tool(name, override=None):
    """Find an external scanner: explicit path, then env var, then PATH."""
    candidate = override or os.environ.get(TOOL_ENV[name]) or shutil.which(name)
    if not candidate or not (shutil.which(candidate) or Path(candidate).is_file()):
        raise ToolError(
            f"{name} not found. Put it on PATH, set {TOOL_ENV[name]}, "
            f"or pass --{name} PATH."
        )
    return str(candidate)


def _run(command, cwd):
    completed = subprocess.run(
        command, cwd=cwd, capture_output=True, text=True, encoding="utf-8"
    )
    return completed.stdout, completed.stderr


def _load_json(tool, stdout, stderr):
    try:
        return json.loads(stdout)
    except ValueError:
        raise ToolError(
            f"{tool} did not print JSON. stderr was: {stderr.strip()[:500]}"
        ) from None


def _posix(path):
    return str(path).replace("\\", "/")


def run_bandit(tree, cwd=REPO_ROOT):
    stdout, stderr = _run(
        [sys.executable, "-m", "bandit", "-r", tree, "-f", "json", "-q"], cwd
    )
    report = _load_json("bandit", stdout, stderr)
    if report.get("errors"):
        raise ToolError(f"bandit reported errors: {report['errors']}")
    return [
        {
            "tool": "bandit",
            "rule": item["test_id"],
            "rule_name": item["test_name"],
            "severity": item["issue_severity"],
            "confidence": item["issue_confidence"],
            "cwe": f"CWE-{item['issue_cwe']['id']}" if item.get("issue_cwe") else None,
            "file": _posix(item["filename"]),
            "line": item["line_number"],
            "message": item["issue_text"],
        }
        for item in report["results"]
    ]


def run_gitleaks(binary, tree, cwd=REPO_ROOT):
    stdout, stderr = _run(
        [
            binary, "dir", tree, "--no-banner", "--redact",
            "--report-format", "json", "--report-path", "-",
            "--log-level", "error", "--exit-code", "0",
        ],
        cwd,
    )
    report = _load_json("gitleaks", stdout, stderr)
    return [
        {
            "tool": "gitleaks",
            "rule": item["RuleID"],
            "rule_name": item["RuleID"],
            "severity": None,
            "confidence": None,
            "cwe": None,
            "file": _posix(item["File"]),
            "line": item["StartLine"],
            "message": item["Description"],
        }
        for item in report
    ]


def run_trivy(binary, tree, cwd=REPO_ROOT):
    stdout, stderr = _run(
        [
            binary, "fs", "--scanners", "secret", "--format", "json",
            "--quiet", "--skip-version-check", tree,
        ],
        cwd,
    )
    report = _load_json("trivy", stdout, stderr)
    findings = []
    for result in report.get("Results") or []:
        for secret in result.get("Secrets") or []:
            findings.append(
                {
                    "tool": "trivy",
                    "rule": secret["RuleID"],
                    "rule_name": secret.get("Title", secret["RuleID"]),
                    "severity": secret.get("Severity"),
                    "confidence": None,
                    "cwe": None,
                    "file": _posix(Path(tree) / result["Target"]),
                    "line": secret.get("StartLine"),
                    "message": secret.get("Title", ""),
                }
            )
    return findings


def tool_versions(binaries):
    import bandit

    gitleaks_out, _ = _run([binaries["gitleaks"], "version"], REPO_ROOT)
    trivy_out, trivy_err = _run(
        [binaries["trivy"], "version", "--format", "json"], REPO_ROOT
    )
    return {
        "bandit": bandit.__version__,
        "gitleaks": gitleaks_out.strip().removeprefix("v"),
        "trivy": _load_json("trivy", trivy_out, trivy_err)["Version"],
    }


def scan_tree(tree, binaries, cwd=REPO_ROOT):
    """Every finding from every tool for one directory, in a stable order."""
    findings = (
        run_bandit(tree, cwd)
        + run_gitleaks(binaries["gitleaks"], tree, cwd)
        + run_trivy(binaries["trivy"], tree, cwd)
    )
    return sorted(findings, key=lambda f: (f["file"], f["line"] or 0, f["tool"], f["rule"]))


def attribute(findings, tree):
    """Tag each scanner finding with the planted flaw that lives in its file.

    Each planted flaw sits in its own module, so the file decides. A finding
    in any other file is left unattributed and reported separately.
    """
    owner = {f"{tree}/{finding.module}.py": finding.id for finding in FINDINGS}
    return [dict(item, flaw=owner.get(item["file"])) for item in findings]


def secret_scanner_control(binaries):
    """Show that the two secret scanners do fire on something.

    Trivy reports nothing for either variant. Without this, "Trivy found
    nothing" could not be told apart from "Trivy is not working". The token
    is random, has the shape of a GitHub personal access token, is generated
    here at run time and is deleted with its temporary directory. It is never
    written into this repository.
    """
    alphabet = string.ascii_letters + string.digits
    token = "ghp_" + "".join(secrets.choice(alphabet) for _ in range(36))
    with tempfile.TemporaryDirectory(prefix="scanner-control-") as folder:
        Path(folder, "control.py").write_text(
            f'GITHUB_TOKEN = "{token}"\n', encoding="utf-8"
        )
        return {
            "fixture": "a random GitHub-token-shaped string, generated at run time",
            "gitleaks_flagged": bool(run_gitleaks(binaries["gitleaks"], ".", folder)),
            "trivy_flagged": bool(run_trivy(binaries["trivy"], ".", folder)),
        }


def unexpected_in_fixed(fixed_findings, pending=PENDING_FIXES):
    """Findings the gate does not allow in fixed/."""
    return [item for item in fixed_findings if item["flaw"] not in pending]


def _rules(findings, flaw_id, tool):
    return sorted(
        {item["rule"] for item in findings if item["flaw"] == flaw_id and item["tool"] == tool}
    )


def compare(gitleaks=None, trivy=None):
    """Core function behind ``scripts/scan_compare.py``."""
    binaries = {
        "gitleaks": resolve_tool("gitleaks", gitleaks),
        "trivy": resolve_tool("trivy", trivy),
    }
    trees = {name: attribute(scan_tree(name, binaries), name) for name in VARIANTS}

    matrix = []
    for finding in FINDINGS:
        before = {tool: _rules(trees["vulnerable"], finding.id, tool) for tool in TOOLS}
        after = {tool: _rules(trees["fixed"], finding.id, tool) for tool in TOOLS}
        matrix.append(
            {
                "id": finding.id,
                "title": finding.title,
                "cwe": finding.cwe,
                "file": f"{finding.module}.py",
                "fix_pending": finding.id in PENDING_FIXES,
                "before": before,
                "after": after,
                "flagged_before": any(before.values()),
                "flagged_after": any(after.values()),
            }
        )

    unexpected = unexpected_in_fixed(trees["fixed"])
    summary = {
        "flaws": len(matrix),
        "flagged_before_by": {
            tool: sum(bool(row["before"][tool]) for row in matrix) for tool in TOOLS
        },
        "flagged_before_by_any": sum(row["flagged_before"] for row in matrix),
        "missed_by_every_scanner": [
            row["id"] for row in matrix if not row["flagged_before"]
        ],
        "findings_in_vulnerable": len(trees["vulnerable"]),
        "findings_in_fixed": len(trees["fixed"]),
        "unattributed": sum(
            item["flaw"] is None for name in VARIANTS for item in trees[name]
        ),
    }
    return {
        "tools": tool_versions(binaries),
        "commands": COMMANDS,
        "control": secret_scanner_control(binaries),
        "summary": summary,
        "gate": {
            "name": "fixed/ has no scanner findings",
            "passed": not unexpected,
            "unexpected_findings": unexpected,
        },
        "matrix": matrix,
        "findings": trees,
    }


def _cell(rules_by_tool):
    parts = [
        f"{tool}: {', '.join(rules)}" for tool, rules in rules_by_tool.items() if rules
    ]
    return "; ".join(parts) if parts else "none"


def summary_lines(document):
    summary = document["summary"]
    by_tool = summary["flagged_before_by"]
    missed = summary["missed_by_every_scanner"]
    lines = [
        f"Scanners flagged {summary['flagged_before_by_any']} of {summary['flaws']} "
        f"planted flaws in vulnerable/ (Bandit {by_tool['bandit']}, "
        f"gitleaks {by_tool['gitleaks']}, Trivy {by_tool['trivy']}).",
        f"Missed by every scanner: {', '.join(missed) if missed else 'none'}.",
        f"Findings in vulnerable/: {summary['findings_in_vulnerable']}. "
        f"Findings in fixed/: {summary['findings_in_fixed']}.",
    ]
    return lines


def gate_line(document):
    gate = document["gate"]
    if gate["passed"]:
        return f"GATE PASSED: {gate['name']}."
    where = ", ".join(
        f"{item['tool']} {item['rule']} at {item['file']}:{item['line']}"
        for item in gate["unexpected_findings"]
    )
    return f"GATE FAILED: {gate['name']}. Found: {where}"


def _finding_rows(document):
    rows = []
    for tree in VARIANTS:
        for item in document["findings"][tree]:
            level = "/".join(x for x in (item["severity"], item["confidence"]) if x)
            rows.append(
                [
                    f"{item['file']}:{item['line']}",
                    item["tool"],
                    item["rule"],
                    level or "n/a",
                    item["cwe"] or "n/a",
                    item["flaw"] or "unattributed",
                    item["message"],
                ]
            )
    return rows


def to_text(document):
    headers = ["ID", "Flaw", "Flagged in vulnerable/", "Flagged in fixed/"]
    rows = [
        [row["id"], row["title"], _cell(row["before"]), _cell(row["after"])]
        for row in document["matrix"]
    ]
    versions = ", ".join(f"{tool} {version}" for tool, version in document["tools"].items())
    return "\n".join(
        [text_table(headers, rows), "", *summary_lines(document), f"Tools: {versions}.",
         gate_line(document)]
    )


def to_markdown(document):
    control = document["control"]
    versions = ", ".join(f"{tool} {version}" for tool, version in document["tools"].items())
    matrix_rows = [
        [row["id"], row["title"], row["cwe"], _cell(row["before"]), _cell(row["after"])]
        for row in document["matrix"]
    ]
    lines = [
        "# Scanner comparison",
        "",
        "Generated by `python scripts/scan_compare.py`. Do not edit by hand.",
        "",
        f"Tools: {versions}.",
        "",
        *[f"- {line}" for line in summary_lines(document)],
        f"- {gate_line(document)}",
        "",
        "## Which flaws each scanner reported",
        "",
        markdown_table(
            ["ID", "Flaw", "CWE", "Flagged in `vulnerable/`", "Flagged in `fixed/`"],
            matrix_rows,
        ),
        "",
        "A finding is matched to a flaw by file, because each planted flaw has its",
        "own module. Rule ids are listed per tool.",
        "",
        "## Every scanner finding",
        "",
        markdown_table(
            ["Location", "Tool", "Rule", "Severity/confidence", "Tool's CWE", "Flaw", "Message"],
            _finding_rows(document),
        ),
        "",
        "## Control: do the secret scanners fire at all?",
        "",
        "Trivy reported nothing for either tree, so it needs a check that it can",
        f"report something. Fixture: {control['fixture']}.",
        "",
        f"- gitleaks flagged the fixture: {'yes' if control['gitleaks_flagged'] else 'NO'}",
        f"- Trivy flagged the fixture: {'yes' if control['trivy_flagged'] else 'NO'}",
        "",
        "## Commands",
        "",
        *[f"- `{command}`" for command in document["commands"].values()],
        "",
    ]
    return "\n".join(lines)


def to_json(document):
    return json.dumps(document, indent=2) + "\n"


def report_files(document, reports_dir):
    return {
        reports_dir / "scanner-comparison.json": to_json(document),
        reports_dir / "scanner-comparison.md": to_markdown(document),
    }
