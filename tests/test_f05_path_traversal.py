"""F-05 regression tests: path traversal in attachment names (CWE-22).

The exploit itself is in tests/test_exploits.py::test_exploit[F-05-fixed].

Tests named test_guard_* or test_policy_* also pass on the first version of
the fix. They pin behaviour down; they do not prove the later changes. The
tests that do are named in findings/F-05-path-traversal.md.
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


def make_link(target, link, kind="symlink", is_dir=False):
    """Create a symlink or hard link, skipping only where the OS cannot.

    Creating a symlink on Windows needs a privilege many accounts lack, so an
    error there skips the test with the reason. Everywhere else links always
    work, so an error is real and fails the test instead of hiding in a skip.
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


def test_guard_a_file_symlink_out_of_the_folder_stays_refused(fixed):
    """Guard, not a regression test: the first version refused this too,
    because it already compared the resolved file path with the folder."""
    make_link(fixed.canary_path, fixed.storage_dir / "3" / "link.txt")
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.read_attachment(
            fixed.conn, fixed.users["bob"], 3, "link.txt", str(fixed.storage_dir)
        )


def test_policy_an_in_folder_file_symlink_is_allowed(fixed):
    """The exact link policy: a link to a file in the same folder is read."""
    make_link(fixed.storage_dir / "3" / "screenshot.txt", fixed.storage_dir / "3" / "alias.txt")
    data = fixed.variant.attachments.read_attachment(
        fixed.conn, fixed.users["bob"], 3, "alias.txt", str(fixed.storage_dir)
    )
    assert data.startswith(b"bob screenshot")


def _link_ticket_dir_to_secret(tmp_path):
    """A storage root where ticket 3's folder is a symlink to a secret folder."""
    storage = tmp_path / "attachments"
    secret = tmp_path / "secret"
    secret.mkdir(parents=True)
    (secret / "stolen.txt").write_bytes(b"secret ticket-1 data\n")
    storage.mkdir()
    make_link(secret, storage / "3", is_dir=True)
    return str(storage), secret


def test_a_symlinked_ticket_directory_is_refused_for_reads(fixed, tmp_path):
    """Regression test: fails on the first version, which resolved the
    ticket folder and so followed the link."""
    storage, secret = _link_ticket_dir_to_secret(tmp_path)
    app, bob = fixed.variant, fixed.users["bob"]
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.read_attachment(fixed.conn, bob, 3, "stolen.txt", storage)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.save_attachment(fixed.conn, bob, 3, "x.txt", b"x", storage)
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.list_attachments(fixed.conn, bob, 3, storage)
    assert sorted(path.name for path in secret.iterdir()) == ["stolen.txt"]


def test_save_refuses_a_dangling_ticket_folder_link_before_creating_anything(fixed, tmp_path):
    """Regression test: save now validates the folder before creating it.

    The earlier code created the folder first and failed with FileExistsError
    on a dangling link instead of refusing it.
    """
    storage = tmp_path / "attachments"
    storage.mkdir()
    target = tmp_path / "not-yet-there"
    make_link(target, storage / "3", is_dir=True)
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.attachments.save_attachment(
            fixed.conn, fixed.users["bob"], 3, "x.txt", b"x", str(storage)
        )
    assert not target.exists(), "nothing may be created through the link"


def test_known_limit_a_hard_link_passes_confinement(fixed):
    """Known limit, not a protection: path resolution cannot see hard links,
    so a hard link to a file outside the store is read. See the write-up."""
    make_link(fixed.canary_path, fixed.storage_dir / "3" / "hard.txt", kind="hardlink")
    data = fixed.variant.attachments.read_attachment(
        fixed.conn, fixed.users["bob"], 3, "hard.txt", str(fixed.storage_dir)
    )
    assert data.startswith(b"CANARY")


def test_a_symlinked_ticket_directory_leaked_on_the_old_code(vulnerable, tmp_path):
    """Negative control: vulnerable/ follows the same linked folder."""
    storage, _ = _link_ticket_dir_to_secret(tmp_path)
    data = vulnerable.variant.attachments.read_attachment(
        vulnerable.conn, vulnerable.users["bob"], 3, "stolen.txt", storage
    )
    assert data.startswith(b"secret ticket-1 data")


def test_the_old_code_followed_the_same_names(vulnerable):
    data = vulnerable.variant.attachments.read_attachment(
        vulnerable.conn, vulnerable.users["bob"], 3,
        "../../server-config.txt", str(vulnerable.storage_dir),
    )
    assert data.startswith(b"CANARY")
