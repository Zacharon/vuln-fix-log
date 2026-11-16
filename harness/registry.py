"""The six findings: one record each, used by the demo, tests and reports.

CWE ids and names were read from the MITRE CWE REST API (content version
4.21). ``python scripts/check_cwe.py`` compares them with the live API.
"""

import importlib
from dataclasses import dataclass

from .textio import REPO_ROOT

PENDING_DIR = REPO_ROOT / "pending-fixes"
BASELINE_BRANCH = "vulnerable-baseline"


@dataclass(frozen=True)
class Finding:
    id: str
    slug: str
    title: str
    cwe_id: int
    cwe_name: str
    module: str  # file inside vulnerable/ and fixed/ that holds the flaw
    symbol: str  # function or module-level name that holds the flaw
    exploit_module: str

    @property
    def cwe(self):
        return f"CWE-{self.cwe_id}"

    @property
    def location(self):
        suffix = "" if self.symbol.isupper() else "()"
        return f"{self.module}.py: {self.symbol}{suffix}"

    @property
    def number(self):
        return self.id.split("-")[1]

    @property
    def writeup(self):
        return f"findings/{self.id}-{self.slug}.md"

    @property
    def branch(self):
        return f"fix/{self.number}-{self.slug}"

    @property
    def pr_draft(self):
        return f"docs/pull-requests/{self.number}-{self.slug}.md"

    @property
    def pr_title(self):
        return f"Fix {self.id}: {self.title} ({self.cwe})"

    @property
    def pending_marker(self):
        return f"pending-fixes/{self.id}-{self.slug}"

    @property
    def regression_tests(self):
        return f"tests/test_f{self.number}_{self.slug.replace('-', '_')}.py"

    @property
    def fix_paths(self):
        """Every path a fix branch may touch, and nothing else."""
        return frozenset(
            {
                f"fixed/{self.module}.py",
                self.pending_marker,
                self.regression_tests,
                self.writeup,
                self.pr_draft,
            }
        )

    def run_exploit(self, sandbox):
        return importlib.import_module(f"exploits.{self.exploit_module}").run(sandbox)


FINDINGS = (
    Finding(
        id="F-01",
        slug="sql-injection",
        title="SQL injection in ticket search",
        cwe_id=89,
        cwe_name="Improper Neutralization of Special Elements used in an SQL Command",
        module="search",
        symbol="search_tickets",
        exploit_module="f01_sql_injection",
    ),
    Finding(
        id="F-02",
        slug="hardcoded-api-key",
        title="Hardcoded notifier API key",
        cwe_id=798,
        cwe_name="Use of Hard-coded Credentials",
        module="webhooks",
        symbol="NOTIFY_API_KEY",
        exploit_module="f02_hardcoded_api_key",
    ),
    Finding(
        id="F-03",
        slug="idor-ticket-access",
        title="Any user can read or close any ticket (IDOR)",
        cwe_id=639,
        cwe_name="Authorization Bypass Through User-Controlled Key",
        module="tickets",
        symbol="get_ticket",
        exploit_module="f03_idor",
    ),
    Finding(
        id="F-04",
        slug="weak-password-hash",
        title="Passwords stored as unsalted MD5",
        cwe_id=916,
        cwe_name="Use of Password Hash With Insufficient Computational Effort",
        module="auth",
        symbol="hash_password",
        exploit_module="f04_weak_password_hash",
    ),
    Finding(
        id="F-05",
        slug="path-traversal",
        title="Path traversal in attachment names",
        cwe_id=22,
        cwe_name="Improper Limitation of a Pathname to a Restricted Directory",
        module="attachments",
        symbol="_attachment_path",
        exploit_module="f05_path_traversal",
    ),
    Finding(
        id="F-06",
        slug="command-injection",
        title="OS command injection in ticket export",
        cwe_id=78,
        cwe_name="Improper Neutralization of Special Elements used in an OS Command",
        module="exports",
        symbol="export_ticket",
        exploit_module="f06_command_injection",
    ),
)


def pending_fixes():
    """Ids of findings whose fix has not landed in fixed/ on this branch.

    One marker file per finding lives in pending-fixes/. The branch that
    fixes a flaw deletes that flaw's marker in the same commit, so the six
    fix branches never edit a shared line and merge without conflicts. On
    main the directory is gone and every exploit must be refused by fixed/.
    A marker cannot hide a regression: the exploit test for a pending fix is
    a strict xfail, so a marker left on a fixed flaw fails the suite.
    """
    if not PENDING_DIR.is_dir():
        return frozenset()
    return frozenset(path.name[:4] for path in PENDING_DIR.glob("F-*"))


PENDING_FIXES = pending_fixes()

# One more marker, deleted by the commit on main that adds the generated
# reports. Until then the tree is not "finished" and report checks are off.
REPORTS_MARKER = PENDING_DIR / "reports-not-generated"

# True only on the finished tree: every fix merged and the reports committed.
# Generated reports and the README table exist, and are checked, only there.
FINISHED = not PENDING_FIXES and not REPORTS_MARKER.exists()


def by_id(finding_id):
    for finding in FINDINGS:
        if finding.id == finding_id:
            return finding
    raise KeyError(f"unknown finding {finding_id!r}")
