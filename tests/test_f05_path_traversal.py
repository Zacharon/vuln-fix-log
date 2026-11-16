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
    # character in a file name, so these are legal names there. The trailing
    # forms matter on Windows, which strips a trailing dot or space from a
    # path segment, so "..\\..\\x." still climbs out.
    BAD_NAMES += [
        "..\\1\\boot-log.txt",
        "..\\..\\server-config.txt",
        "..\\..\\server-config.txt.",
        ".\\..\\..\\server-config.txt",
        "foo\\..\\..\\server-config.txt",
    ]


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


def test_a_file_symlink_that_points_out_of_the_folder_is_refused(fixed):
    """The check is on the resolved path, so a planted file link does not help."""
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


def _link_ticket_dir_to_secret(tmp_path):
    """Build a storage root where ticket 3's folder is a symlink to a
    secret directory. Returns (storage_dir, secret_file) or skips."""
    storage = tmp_path / "attachments"
    secret = tmp_path / "secret"
    secret.mkdir(parents=True)
    (secret / "stolen.txt").write_bytes(b"secret ticket-1 data\n")
    storage.mkdir()
    try:
        os.symlink(secret, storage / "3", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks (usual on Windows)")
    return str(storage), "stolen.txt"


def test_a_symlinked_ticket_directory_is_refused_for_reads(fixed, tmp_path):
    """bob owns ticket 3, but its folder is a link to another directory.

    The first fix trusted the resolved folder and let this through. The
    completed fix compares the resolved folder with its expected location.
    """
    storage, name = _link_ticket_dir_to_secret(tmp_path)
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.read_attachment(fixed.conn, fixed.users["bob"], 3, name, storage)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.save_attachment(fixed.conn, fixed.users["bob"], 3, "x.txt", b"x", storage)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.list_attachments(fixed.conn, fixed.users["bob"], 3, storage)


def test_a_symlinked_ticket_directory_leaked_on_the_old_code(vulnerable, tmp_path):
    """Negative control: the same linked directory is followed by vulnerable/."""
    storage, name = _link_ticket_dir_to_secret(tmp_path)
    data = vulnerable.variant.attachments.read_attachment(
        vulnerable.conn, vulnerable.users["bob"], 3, name, storage
    )
    assert data.startswith(b"secret ticket-1 data")


def test_the_old_code_followed_the_same_names(vulnerable):
    data = vulnerable.variant.attachments.read_attachment(
        vulnerable.conn, vulnerable.users["bob"], 3,
        "../../server-config.txt", str(vulnerable.storage_dir),
    )
    assert data.startswith(b"CANARY")
