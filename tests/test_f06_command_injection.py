"""F-06 regression tests: OS command injection in ticket export (CWE-78).

The exploit itself is in tests/test_exploits.py::test_exploit[F-06-fixed].
"""

import ast
import os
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
# label is rejected whatever the case. Caught by cross-vendor review.
RESERVED_LABELS = [
    "NUL", "CON", "PRN", "AUX",
    "COM1", "COM9", "LPT1", "LPT9",
    "nul", "Con", "aUx", "com1",
]


@pytest.mark.parametrize("label", BAD_LABELS + RESERVED_LABELS)
def test_labels_outside_the_allow_list_are_refused(fixed, label):
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.exports.export_ticket(
            fixed.conn, fixed.users["bob"], 3, label,
            str(fixed.storage_dir), str(fixed.export_dir),
        )
    assert not list(fixed.export_dir.iterdir()), "a refused export must write nothing"


def test_a_name_that_merely_contains_a_device_word_is_still_allowed(fixed):
    """Only an exact device basename is rejected, not any name near one."""
    result = fixed.variant.exports.export_ticket(
        fixed.conn, fixed.users["bob"], 3, "NUL-backup_01",
        str(fixed.storage_dir), str(fixed.export_dir),
    )
    assert result.archive.endswith("NUL-backup_01.zip")


def test_export_module_cannot_start_a_process(fixed):
    """The cause was a shell. The fixed module imports nothing that runs one."""
    tree = ast.parse((fixed.variant.source_dir / "exports.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported == {"os", "re", "zipfile", "dataclasses", "pathlib"}
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & {"system", "popen", "startfile", "run", "Popen", "call"}


def test_longest_allowed_label_still_exports(fixed):
    label = "A" * 60 + "_-09"
    result = fixed.variant.exports.export_ticket(
        fixed.conn, fixed.users["bob"], 3, label,
        str(fixed.storage_dir), str(fixed.export_dir),
    )
    assert result.log == "added 1 file(s)"
    assert [path.name for path in fixed.export_dir.iterdir()] == [f"{label}.zip"]


def test_an_attachment_symlink_out_of_the_folder_is_not_exported(fixed):
    """zipfile follows a file symlink, so the export must skip an escaping one.

    The first fix removed the shell but handed every directory entry to
    zipfile. Caught by cross-vendor review.
    """
    link = fixed.storage_dir / "3" / "leak.txt"
    try:
        os.symlink(fixed.canary_path, link)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks (usual on Windows)")
    result = fixed.variant.exports.export_ticket(
        fixed.conn, fixed.users["bob"], 3, "dump",
        str(fixed.storage_dir), str(fixed.export_dir),
    )
    with zipfile.ZipFile(result.archive) as bundle:
        names = bundle.namelist()
        assert "3/leak.txt" not in names
        assert names == ["3/screenshot.txt"]
        for name in names:
            assert b"CANARY" not in bundle.read(name)
    assert result.log == "added 1 file(s)"


def test_a_symlinked_ticket_directory_is_refused_for_export(fixed, tmp_path):
    """A ticket folder that is a link to another directory is refused."""
    storage = tmp_path / "attachments"
    secret = tmp_path / "secret"
    secret.mkdir(parents=True)
    (secret / "stolen.txt").write_bytes(b"secret\n")
    storage.mkdir()
    try:
        os.symlink(secret, storage / "3", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks (usual on Windows)")
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.exports.export_ticket(
            fixed.conn, fixed.users["bob"], 3, "dump", str(storage), str(fixed.export_dir)
        )
    assert not list(fixed.export_dir.iterdir())
