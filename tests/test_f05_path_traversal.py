"""F-05 regression tests: path traversal in attachment names (CWE-22).

The exploit itself is in tests/test_exploits.py::test_exploit[F-05-fixed].
"""

import os
import sys

import pytest

BAD_NAMES = [
    "../1/boot-log.txt",
    "../../server-config.txt",
    "sub/../../1/boot-log.txt",
    "nested/file.txt",
    "..",
    ".",
    "",
]
if sys.platform == "win32":
    # Backslash is a separator only on Windows. On POSIX it is an ordinary
    # character in a file name, so these are legal names there.
    BAD_NAMES += ["..\\1\\boot-log.txt", "..\\..\\server-config.txt"]


@pytest.mark.parametrize("name", BAD_NAMES)
def test_names_that_leave_the_ticket_folder_are_refused(fixed, name):
    app, bob, storage = fixed.variant, fixed.users["bob"], str(fixed.storage_dir)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.read_attachment(fixed.conn, bob, 3, name, storage)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.save_attachment(fixed.conn, bob, 3, name, b"x", storage)


def test_absolute_paths_are_refused(fixed):
    app, bob, storage = fixed.variant, fixed.users["bob"], str(fixed.storage_dir)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.read_attachment(fixed.conn, bob, 3, str(fixed.canary_path), storage)


def test_nothing_is_written_outside_the_store(fixed):
    app, bob, storage = fixed.variant, fixed.users["bob"], str(fixed.storage_dir)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.save_attachment(fixed.conn, bob, 3, "../../planted.txt", b"x", storage)
    assert sorted(path.name for path in (fixed.root / "data").iterdir()) == [
        "attachments", "exports", "server-config.txt",
    ]


def test_a_symlink_inside_the_folder_cannot_point_out_of_it(fixed):
    """The check is on the resolved path, so a planted link does not help."""
    link = fixed.storage_dir / "3" / "link.txt"
    try:
        os.symlink(fixed.canary_path, link)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks (usual on Windows)")
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.read_attachment(
            fixed.conn, fixed.users["bob"], 3, "link.txt", str(fixed.storage_dir)
        )


def test_the_old_code_followed_the_same_names(vulnerable):
    data = vulnerable.variant.attachments.read_attachment(
        vulnerable.conn, vulnerable.users["bob"], 3,
        "../../server-config.txt", str(vulnerable.storage_dir),
    )
    assert data.startswith(b"CANARY")
