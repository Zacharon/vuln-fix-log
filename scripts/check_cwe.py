"""Compare the CWE ids and names in the registry with the MITRE CWE API.

    python scripts/check_cwe.py           table on stdout
    python scripts/check_cwe.py --json    the same as JSON

Needs network access to cwe-api.mitre.org, so it is not part of the tests or
of CI. Run it by hand when a CWE entry is added or after a new CWE release.

Exit codes: 0 every name matches, 1 a name differs, 2 the API was not reachable.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness.registry import FINDINGS  # noqa: E402
from harness.textio import fail, text_table  # noqa: E402

API = "https://cwe-api.mitre.org/api/v1/cwe"


def fetch(path):
    with urllib.request.urlopen(f"{API}/{path}", timeout=30) as response:  # noqa: S310
        return json.load(response)


def compare():
    """Core function: one row per finding plus the CWE content version."""
    rows = []
    for finding in FINDINGS:
        official = fetch(f"weakness/{finding.cwe_id}")["Weaknesses"][0]["Name"]
        rows.append(
            {
                "id": finding.id,
                "cwe": finding.cwe,
                "registry_name": finding.cwe_name,
                "official_name": official,
                "matches": official == finding.cwe_name,
            }
        )
    return {
        "cwe_content_version": fetch("version")["ContentVersion"],
        "all_match": all(row["matches"] for row in rows),
        "rows": rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)
    try:
        document = compare()
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError) as error:
        fail(f"could not read the CWE API at {API}: {error}", code=2)

    if args.json:
        print(json.dumps(document, indent=2))
    else:
        print(
            text_table(
                ["ID", "CWE", "Matches", "Official name"],
                [
                    [row["id"], row["cwe"], "yes" if row["matches"] else "NO", row["official_name"]]
                    for row in document["rows"]
                ],
            )
        )
        print(f"\nCWE content version {document['cwe_content_version']}.")
    return 0 if document["all_match"] else 1


if __name__ == "__main__":
    sys.exit(main())
