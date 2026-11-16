"""Rewrite the generated findings table in README.md.

    python scripts/build_readme.py           rewrite the table in README.md
    python scripts/build_readme.py --json    print the table as JSON
    python scripts/build_readme.py --check   do not write; fail if README.md
                                             is out of date

Reads the committed JSON reports in reports/. Runs no scanner.

Exit codes: 0 ok, 1 README.md is out of date, 2 a report or marker is missing.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness import readme  # noqa: E402
from harness.registry import FINISHED  # noqa: E402
from harness.textio import fail, sync_reports  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print the table as JSON")
    parser.add_argument(
        "--check", action="store_true", help="compare instead of rewriting README.md"
    )
    args = parser.parse_args(argv)

    if not FINISHED:
        return sync_reports({}, args.check, FINISHED, "python scripts/build_readme.py")
    try:
        block = readme.build_block()
        files = readme.report_files()
    except readme.ReadmeError as error:
        fail(str(error), code=2)

    print(json.dumps({"markdown": block}, indent=2) if args.json else block)
    return sync_reports(
        files, check=args.check, finished=FINISHED,
        regenerate_with="python scripts/build_readme.py",
    )


if __name__ == "__main__":
    sys.exit(main())
