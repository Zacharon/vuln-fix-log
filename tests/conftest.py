"""Shared fixtures.

Every test gets its own sandbox: one variant of the app with a fresh
in-memory database and a temporary directory. Nothing listens on a port.
"""

import os

import pytest

from harness import scan
from harness.registry import FINISHED
from harness.sandbox import VARIANTS, Sandbox


@pytest.fixture
def sandbox_for():
    """Factory: sandbox_for("fixed") or sandbox_for("vulnerable", api_key=...)."""
    opened = []

    def make(variant_name, **options):
        sandbox = Sandbox(variant_name, **options)
        sandbox.__enter__()
        opened.append(sandbox)
        return sandbox

    yield make
    for sandbox in opened:
        sandbox.__exit__(None, None, None)


@pytest.fixture(params=VARIANTS)
def either(request, sandbox_for):
    """Runs the test once per variant. Used for behaviour both must share."""
    return sandbox_for(request.param)


@pytest.fixture
def fixed(sandbox_for):
    return sandbox_for("fixed")


@pytest.fixture
def vulnerable(sandbox_for):
    return sandbox_for("vulnerable")


def external_scanners():
    """Paths to gitleaks and Trivy, or skip.

    They are separate binaries, so a plain local run may not have them. CI
    sets REQUIRE_SCANNERS=1, which turns the skip into a failure so the
    scanner tests cannot be skipped there without anyone noticing.
    """
    try:
        return {name: scan.resolve_tool(name) for name in ("gitleaks", "trivy")}
    except scan.ToolError as error:
        if os.environ.get("REQUIRE_SCANNERS") == "1":
            pytest.fail(f"REQUIRE_SCANNERS=1 but {error}")
        pytest.skip(str(error))


@pytest.fixture(scope="session")
def scanners():
    return external_scanners()


@pytest.fixture(scope="session")
def comparison(scanners):
    """One full scanner comparison, shared by the tests that read it."""
    return scan.compare()


needs_finished_tree = pytest.mark.skipif(
    not FINISHED,
    reason="pending-fixes/ has markers; reports exist only for the finished tree",
)
