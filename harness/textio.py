"""Small shared helpers for tables and for writing generated files."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def text_table(headers, rows):
    """Plain fixed-width table for a terminal."""
    table = [list(map(str, headers))] + [list(map(str, row)) for row in rows]
    widths = [max(len(row[i]) for row in table) for i in range(len(headers))]
    lines = []
    for index, row in enumerate(table):
        lines.append("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
        if index == 0:
            lines.append("  ".join("-" * width for width in widths))
    return "\n".join(lines)


def markdown_table(headers, rows):
    def line(cells):
        return "| " + " | ".join(str(cell).replace("|", "\\|") for cell in cells) + " |"

    return "\n".join([line(headers), line(["---"] * len(headers))] + [line(r) for r in rows])


def write_text(path, text):
    """Write with LF line endings on every platform, so reruns do not churn."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def read_text(path):
    with open(path, encoding="utf-8", newline="") as handle:
        return handle.read().replace("\r\n", "\n")


def stale_files(expected):
    """Given {path: expected text}, return the paths whose content differs."""
    return [
        path
        for path, text in expected.items()
        if not path.exists() or read_text(path) != text
    ]


def sync_reports(files, check, finished, regenerate_with):
    """Write the committed reports, or with ``check`` compare against them.

    Reports describe the finished tree. On a branch that still has markers
    in pending-fixes/ they are neither written nor compared, so the six fix
    branches never touch a shared generated file. Messages go to stderr so
    that ``--json`` output on stdout stays valid JSON. Returns an exit status.
    """
    if not finished:
        print(
            "note: this branch still has markers in pending-fixes/. Reports are "
            "committed only for the finished tree, so none were written or compared.",
            file=sys.stderr,
        )
        return 0
    names = ", ".join(relative(path) for path in files)
    if check:
        stale = stale_files(files)
        if stale:
            print(
                "error: out of date: "
                + ", ".join(relative(path) for path in stale)
                + f". Run `{regenerate_with}` and commit.",
                file=sys.stderr,
            )
            return 1
        print(f"Committed reports are current: {names}", file=sys.stderr)
        return 0
    for path, text in files.items():
        write_text(path, text)
    print(f"Wrote {names}", file=sys.stderr)
    return 0


def fail(message, code=2):
    """Print an error a person can act on and exit non-zero."""
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(code)


def relative(path):
    return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
