from pathlib import Path
from zipfile import ZipFile

from scanner.sandbox.container.entrypoint import _safe_archive_target, _try_extract


def test_safe_archive_target_rejects_absolute_and_traversal_paths(tmp_path):
    assert _safe_archive_target(tmp_path, "../escape.py") is None
    assert _safe_archive_target(tmp_path, "/etc/passwd") is None
    assert _safe_archive_target(tmp_path, "C:/Windows/system.ini") is None


def test_safe_archive_target_accepts_nested_relative_path(tmp_path):
    target = _safe_archive_target(tmp_path, "src/main.py")
    assert target == (tmp_path / "src" / "main.py").resolve()


def test_zip_extraction_skips_traversal_and_extracts_safe_members(tmp_path):
    artifact_dir = tmp_path / "artifact"
    artifact_dir.mkdir()
    archive_path = artifact_dir / "artifact"
    with ZipFile(archive_path, "w") as archive:
        archive.writestr("../outside.py", "print('escape')")
        archive.writestr("src/main.py", "print('safe')")

    _try_extract(archive_path, artifact_dir)

    assert not (tmp_path / "outside.py").exists()
    assert (artifact_dir / "src" / "main.py").read_text() == "print('safe')"
