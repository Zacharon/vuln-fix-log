"""F-06 regression tests: OS command injection in ticket export (CWE-78).

The exploit itself is in tests/test_exploits.py::test_exploit[F-06-fixed].

Tests named test_guard_* or test_policy_* also pass on the first version of
the fix. The tests that prove each later change are named in
findings/F-06-command-injection.md.
"""

import ast
import os
import sys
import zipfile

import pytest

BAD_LABELS = [
    "x & echo injected",
    "x; echo injected",
    "x | echo injected",
    "$(echo injected)",
    "`echo injected`",
    "x\necho injected",
    "../outside",
    "with space",
    "",
    "a" * 65,
]

# Windows reserved device names. "NUL.zip" still names the device, so the
# label is rejected whatever its case.
RESERVED_LABELS = [
    "NUL", "CON", "PRN", "AUX",
    "COM1", "COM9", "LPT1", "LPT9",
    "nul", "Con", "aUx", "com1",
]


def make_link(target, link, kind="symlink", is_dir=False):
    """Create a symlink or hard link, skipping only where the OS cannot.

    On Windows an error skips with the reason; everywhere else it fails.
    """
    try:
        if kind == "hardlink":
            os.link(target, link)
        else:
            os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError) as error:
        if sys.platform == "win32":
            pytest.skip(f"this Windows account cannot create a {kind}: {error}")
        raise


def export(sandbox, label="dump", storage=None):
    return sandbox.variant.exports.export_ticket(
        sandbox.conn, sandbox.users["bob"], 3, label,
        str(storage or sandbox.storage_dir), str(sandbox.export_dir),
    )


@pytest.mark.parametrize("label", BAD_LABELS + RESERVED_LABELS)
def test_labels_outside_the_allow_list_are_refused(fixed, label):
    with pytest.raises(fixed.variant.errors.InvalidInput):
        export(fixed, label)
    assert not list(fixed.export_dir.iterdir()), "a refused export must write nothing"


def test_guard_a_name_that_merely_contains_a_device_word_is_still_allowed(fixed):
    assert export(fixed, "NUL-backup_01").archive.endswith("NUL-backup_01.zip")


def test_guard_export_module_cannot_start_a_process(fixed):
    """The cause was a shell. The fixed module imports nothing that runs one."""
    tree = ast.parse((fixed.variant.source_dir / "exports.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported <= {"os", "re", "zipfile", "dataclasses", "pathlib"}
    assert "subprocess" not in imported
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & {"system", "popen", "startfile", "run", "Popen", "call"}


def test_guard_longest_allowed_label_still_exports(fixed):
    label = "A" * 60 + "_-09"
    result = export(fixed, label)
    assert result.log == "added 1 file(s)"
    assert [path.name for path in fixed.export_dir.iterdir()] == [f"{label}.zip"]


def test_an_attachment_symlink_out_of_the_folder_is_skipped_and_reported(fixed):
    """Regression test: the first version archived the link's target."""
    make_link(fixed.canary_path, fixed.storage_dir / "3" / "leak.txt")
    result = export(fixed)
    with zipfile.ZipFile(result.archive) as bundle:
        assert bundle.namelist() == ["3/screenshot.txt"]
        assert all(b"CANARY" not in bundle.read(name) for name in bundle.namelist())
    assert result.skipped == (("leak.txt", "resolves outside the ticket folder"),)
    assert result.log == (
        "added 1 file(s); skipped 1: leak.txt (resolves outside the ticket folder)"
    )


def test_a_directory_in_the_ticket_folder_is_skipped_and_reported(fixed):
    """Regression test: anything that is not a regular file is left out, and
    the result says so. The first version had no way to report it."""
    (fixed.storage_dir / "3" / "nested").mkdir()
    result = export(fixed)
    with zipfile.ZipFile(result.archive) as bundle:
        assert bundle.namelist() == ["3/screenshot.txt"]
    assert result.skipped == (("nested", "not a regular file"),)
    assert "skipped 1: nested (not a regular file)" in result.log


def test_policy_an_in_folder_symlink_is_exported(fixed):
    """The exact link policy: a link to a file in the same folder resolves
    inside it, so it is archived under its own name with the target's bytes."""
    make_link(fixed.storage_dir / "3" / "screenshot.txt", fixed.storage_dir / "3" / "alias.txt")
    result = export(fixed)
    with zipfile.ZipFile(result.archive) as bundle:
        assert bundle.namelist() == ["3/alias.txt", "3/screenshot.txt"]
        assert bundle.read("3/alias.txt") == bundle.read("3/screenshot.txt")
    assert "skipped" not in result.log


def test_a_symlinked_ticket_directory_is_refused_for_export(fixed, tmp_path):
    """Regression test: the first version exported the linked folder."""
    storage = tmp_path / "attachments"
    secret = tmp_path / "secret"
    secret.mkdir(parents=True)
    (secret / "stolen.txt").write_bytes(b"secret\n")
    storage.mkdir()
    make_link(secret, storage / "3", is_dir=True)
    with pytest.raises(fixed.variant.errors.InvalidInput):
        export(fixed, storage=storage)
    assert not list(fixed.export_dir.iterdir())


def test_known_limit_a_hard_link_is_exported(fixed):
    """Known limit, not a protection: a hard link looks like an ordinary file,
    so its content is archived. See the write-up."""
    make_link(fixed.canary_path, fixed.storage_dir / "3" / "hard.txt", kind="hardlink")
    result = export(fixed)
    with zipfile.ZipFile(result.archive) as bundle:
        assert bundle.read("3/hard.txt").startswith(b"CANARY")
