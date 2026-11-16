"""Run each exploit against vulnerable/ and then fixed/, and show the result.

    python demo.py            table on stdout, reports/exploit-results.* rewritten
    python demo.py --json     the same results as JSON on stdout
    python demo.py --check    do not write; fail if the committed reports differ

Uses only the standard library. Everything runs in this process against an
in-memory database and a temporary directory. No server is started.

Exit code 0 means every exploit succeeded on vulnerable/ and was refused by
fixed/ (or, on a branch with fixes still pending, that each exploit behaved
as that branch expects). Exit code 1 means a result was not as expected, or
with --check that a committed report is out of date.
"""

import argparse
import sys

from harness import runner
from harness.registry import FINISHED
from harness.textio import REPO_ROOT, sync_reports

REPORTS_DIR = REPO_ROOT / "reports"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with the committed reports instead of rewriting them",
    )
    args = parser.parse_args(argv)

    document = runner.run_all()
    print(runner.to_json(document) if args.json else runner.to_text(document) + "\n", end="")

    status = 0 if document["summary"]["all_as_expected"] else 1
    synced = sync_reports(
        runner.report_files(document, REPORTS_DIR),
        check=args.check,
        finished=FINISHED,
        regenerate_with="python demo.py",
    )
    return status or synced


if __name__ == "__main__":
    sys.exit(main())
