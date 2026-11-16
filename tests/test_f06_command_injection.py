"""F-06 regression tests: OS command injection in ticket export (CWE-78).

The exploit itself is in tests/test_exploits.py::test_exploit[F-06-fixed].
"""

import ast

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


@pytest.mark.parametrize("label", BAD_LABELS)
def test_labels_outside_the_allow_list_are_refused(fixed, label):
    app = fixed.variant
    with pytest.raises(app.errors.InvalidInput):
        app.exports.export_ticket(
            fixed.conn, fixed.users["bob"], 3, label,
            str(fixed.storage_dir), str(fixed.export_dir),
        )
    assert not list(fixed.export_dir.iterdir()), "a refused export must write nothing"


def test_export_module_cannot_start_a_process(fixed):
    """The cause was a shell. The fixed module imports nothing that runs one."""
    tree = ast.parse((fixed.variant.source_dir / "exports.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported == {"os", "re", "zipfile", "dataclasses"}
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
