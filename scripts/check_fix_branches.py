"""Check that every finding has a fix branch ready to open as a pull request.

    python scripts/check_fix_branches.py               table, report rewritten
    python scripts/check_fix_branches.py --json        the same as JSON
    python scripts/check_fix_branches.py --check       do not write; fail if
                                                       the committed report differs
    python scripts/check_fix_branches.py --run-tests   also run each branch's
                                                       own test suite (slow)
    python scripts/check_fix_branches.py --commands    print the push and
                                                       `gh pr create` commands

Needs git and a clone that has the branches, locally or as origin/<name>.
Nothing is pushed and no pull request is opened by this script.

Exit codes: 0 every branch is ready, 1 a branch has a problem or the report
is out of date, 2 git or the history is not usable.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness import branches  # noqa: E402
from harness.registry import FINISHED  # noqa: E402
from harness.textio import REPO_ROOT, fail, sync_reports  # noqa: E402

REPORTS_DIR = REPO_ROOT / "reports"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with the committed report instead of rewriting it",
    )
    parser.add_argument(
        "--run-tests", action="store_true", help="run each branch's own test suite too"
    )
    parser.add_argument(
        "--commands", action="store_true", help="print the publish commands and exit"
    )
    args = parser.parse_args(argv)

    if args.commands:
        print("\n".join(branches.publish_commands()))
        return 0
    if not FINISHED:
        print(
            "note: this branch still has markers in pending-fixes/. The fix "
            "branches are checked from the finished tree (main). Nothing to do here.",
            file=sys.stderr,
        )
        return 0

    try:
        document = branches.verify(run_tests=args.run_tests)
    except branches.GitError as error:
        fail(str(error), code=2)

    print(
        branches.to_json(document) if args.json else branches.to_text(document) + "\n",
        end="",
    )
    status = 0 if document["summary"]["passed"] else 1
    synced = sync_reports(
        branches.report_files(document, REPORTS_DIR),
        check=args.check,
        finished=FINISHED,
        regenerate_with="python scripts/check_fix_branches.py",
    )
    return status or synced


if __name__ == "__main__":
    sys.exit(main())
