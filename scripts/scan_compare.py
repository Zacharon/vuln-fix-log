"""Run Bandit, gitleaks and Trivy over vulnerable/ and fixed/ and compare.

    python scripts/scan_compare.py           table on stdout, reports rewritten
    python scripts/scan_compare.py --json    the same results as JSON
    python scripts/scan_compare.py --check   do not write; fail if the
                                             committed reports differ

Bandit comes from the Python environment. gitleaks and Trivy are found on
PATH, or through GITLEAKS_BIN / TRIVY_BIN, or through --gitleaks / --trivy.

Exit codes: 0 gate passed, 1 gate failed or reports out of date, 2 a scanner
is missing or broke.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness import scan  # noqa: E402
from harness.registry import FINISHED  # noqa: E402
from harness.textio import REPO_ROOT, fail, sync_reports  # noqa: E402

REPORTS_DIR = REPO_ROOT / "reports"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with the committed reports instead of rewriting them",
    )
    parser.add_argument("--gitleaks", metavar="PATH", help="gitleaks binary to use")
    parser.add_argument("--trivy", metavar="PATH", help="trivy binary to use")
    args = parser.parse_args(argv)

    try:
        document = scan.compare(gitleaks=args.gitleaks, trivy=args.trivy)
    except scan.ToolError as error:
        fail(str(error), code=2)

    print(scan.to_json(document) if args.json else scan.to_text(document) + "\n", end="")

    status = 0 if document["gate"]["passed"] else 1
    synced = sync_reports(
        scan.report_files(document, REPORTS_DIR),
        check=args.check,
        finished=FINISHED,
        regenerate_with="python scripts/scan_compare.py",
    )
    return status or synced


if __name__ == "__main__":
    sys.exit(main())
