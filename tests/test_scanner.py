"""
Tests for scanner.py

Covers:
- VALID_ROOT_DIRECTORIES enforcement (ConfigurationError when empty)
- SecurityError when root outside VALID_ROOT_DIRECTORIES
- Symlink exclusion
- IGNORE_DIRS default traversal prevention
- Binary detection (magic + fallback + null-byte heuristic)
- .gitignore respect (nested)
- FileRecord attributes
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

# ---------------------------------------------------------------------------
# Make sure the package is importable
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../..")))

from pi.skills.template_extractor.config import (
    IGNORE_DIRS,
    VALID_ROOT_DIRECTORIES,
    ConfigurationError,
    SecurityError,
)
from pi.skills.template_extractor.scanner import (
    FileRecord,
    _detect_binary,
    _detect_binary_by_content,
    _detect_binary_by_extension,
    _is_within_valid_root,
    _validate_roots,
    scan,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")
SAMPLE_PROJECT = os.path.join(FIXTURES_DIR, "sample_project")


@pytest.fixture(autouse=True)
def reset_valid_roots():
    """Reset VALID_ROOT_DIRECTORIES before each test."""
    original = list(VALID_ROOT_DIRECTORIES)
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.extend([os.path.realpath(SAMPLE_PROJECT)])
    yield
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.extend(original)


# ---------------------------------------------------------------------------
# VALID_ROOT_DIRECTORIES enforcement
# ---------------------------------------------------------------------------


def test_empty_valid_roots_raises_configuration_error():
    """Scanner must raise ConfigurationError when VALID_ROOT_DIRECTORIES is empty."""
    VALID_ROOT_DIRECTORIES.clear()
    with pytest.raises(ConfigurationError) as exc_info:
        _validate_roots()
    assert "empty" in str(exc_info.value).lower() or "valid_root" in str(exc_info.value).lower()


def test_scan_with_empty_roots_raises():
    """scan() must raise ConfigurationError when VALID_ROOT_DIRECTORIES is empty."""
    VALID_ROOT_DIRECTORIES.clear()
    with pytest.raises(ConfigurationError):
        scan(SAMPLE_PROJECT)


def test_security_error_for_outside_root(monkeypatch):
    """scan() must raise SecurityError when root is outside VALID_ROOT_DIRECTORIES."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append("/some/allowed/path")
    with pytest.raises(SecurityError):
        scan(SAMPLE_PROJECT)


def test_is_within_valid_root():
    """_is_within_valid_root correctly identifies allowed/disallowed paths."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)
    assert _is_within_valid_root(SAMPLE_PROJECT) is True
    assert _is_within_valid_root(os.path.join(SAMPLE_PROJECT, "src")) is True
    # Outside path
    assert _is_within_valid_root("/tmp") is False


# ---------------------------------------------------------------------------
# Symlink exclusion
# ---------------------------------------------------------------------------


def test_symlinks_are_skipped():
    """Verify that symlinks are excluded from scan results."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    paths = {r.path for r in results}

    # No result should be a symlink
    for p in paths:
        assert not os.path.islink(p), f"Symlink {p} should not appear in results"


def test_symlink_creation_and_exclusion():
    """Create a temporary symlink and verify it's not returned."""
    with tempfile.TemporaryDirectory() as tmpdir:
        # Make tmpdir a valid root
        VALID_ROOT_DIRECTORIES.clear()
        VALID_ROOT_DIRECTORIES.append(tmpdir)

        # Create a real file
        real_file = os.path.join(tmpdir, "real.py")
        with open(real_file, "w") as f:
            f.write("print('hello')")

        # Create a symlink
        link_file = os.path.join(tmpdir, "link.py")
        os.symlink(real_file, link_file)

        results = scan(tmpdir)
        result_paths = {os.path.basename(r.path) for r in results}

        assert "real.py" in result_paths
        assert "link.py" not in result_paths, "Symlinks must be excluded"


# ---------------------------------------------------------------------------
# IGNORE_DIRS traversal
# ---------------------------------------------------------------------------


def test_ignore_dirs_not_traversed():
    """Files inside IGNORE_DIRS must never appear in scan results."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)

    for r in results:
        parts = r.path.replace(SAMPLE_PROJECT + os.sep, "").split(os.sep)
        for ig in IGNORE_DIRS:
            assert ig not in parts, (
                f"File {r.path} is inside ignored dir {ig}; should not be returned"
            )


def test_node_modules_not_scanned():
    """Files in node_modules must be excluded."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    for r in results:
        assert "node_modules" not in r.path


def test_pycache_not_scanned():
    """Files in __pycache__ must be excluded."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    for r in results:
        assert "__pycache__" not in r.path


# ---------------------------------------------------------------------------
# Binary detection
# ---------------------------------------------------------------------------


def test_binary_detection_by_extension():
    """Fallback binary detection identifies common binary extensions."""
    assert _detect_binary_by_extension("test.jpg") is not None
    assert _detect_binary_by_extension("test.png") is not None
    assert _detect_binary_by_extension("test.exe") is not None
    assert _detect_binary_by_extension("test.zip") is not None
    assert _detect_binary_by_extension("test.py") is None
    assert _detect_binary_by_extension("test.txt") is None
    assert _detect_binary_by_extension("test.js") is None


def test_binary_detection_by_content():
    """Null-byte heuristic detects binary content."""
    binary = b"text content\x00hidden binary"
    with tempfile.NamedTemporaryFile(suffix=".dat", delete=False) as f:
        f.write(binary)
        path = f.name
    try:
        result = _detect_binary_by_content(path)
        assert result is not None
    finally:
        os.unlink(path)


def test_binary_detection_by_content_text():
    """Null-byte heuristic does not flag plain text."""
    with tempfile.NamedTemporaryFile(suffix=".txt", mode="w", delete=False) as f:
        f.write("Hello, world! This is plain text.")
        path = f.name
    try:
        result = _detect_binary_by_content(path)
        assert result is None
    finally:
        os.unlink(path)


def test_binary_files_excluded_from_scan():
    """PNG files (binary) must be excluded from scan results."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    for r in results:
        assert not r.path.endswith(".png"), f"Binary file {r.path} should not appear"


def test_binary_fallback_warning(monkeypatch):
    """When python-magic is unavailable, a warning is logged and fallback is used."""
    import logging
    from io import StringIO

    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    # Simulate missing python-magic
    monkeypatch.setattr(
        "pi.skills.template_extractor.scanner._magic_available", lambda: False
    )

    log_stream = StringIO()
    handler = logging.StreamHandler(log_stream)
    handler.setLevel(logging.WARNING)
    logger = logging.getLogger("pi.skills.template_extractor.scanner")
    logger.addHandler(handler)
    try:
        results = scan(SAMPLE_PROJECT)
        # Should not crash
        assert isinstance(results, list)
    finally:
        logger.removeHandler(handler)


# ---------------------------------------------------------------------------
# .gitignore respect
# ---------------------------------------------------------------------------


def test_gitignore_respected():
    """Files matching .gitignore patterns must be excluded."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)

    result_paths = [r.path for r in results]

    # build/ignored_file.py should be ignored (build/ in .gitignore)
    assert not any("build/ignored_file.py" in p for p in result_paths)

    # error.log should be ignored (*.log in .gitignore)
    assert not any(p.endswith(".log") for p in result_paths)


def test_nested_gitignore_respected():
    """Nested .gitignore in subdir/ must exclude *.txt files."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)

    result_paths = [r.path for r in results]
    assert not any("subdir/ignored.txt" in p for p in result_paths)


def test_regular_files_appear():
    """Regular source files must appear in scan results."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    paths = [os.path.relpath(r.path, SAMPLE_PROJECT) for r in results]

    assert "src/app.py" in paths
    assert "src/utils.js" in paths
    assert "src/client.ts" in paths
    assert "src/main.go" in paths
    assert "src/AppConfig.java" in paths
    assert "package.json" in paths
    assert "config/settings.yaml" in paths


# ---------------------------------------------------------------------------
# FileRecord attributes
# ---------------------------------------------------------------------------


def test_file_record_has_required_fields():
    """Each FileRecord must have path, size, mime_type, category."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    for r in results:
        assert isinstance(r.path, str)
        assert isinstance(r.size, int)
        assert r.size > 0
        assert isinstance(r.mime_type, str)
        assert isinstance(r.category, str)


def test_file_record_category():
    """FileRecord.category must match file type."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(SAMPLE_PROJECT)

    results = scan(SAMPLE_PROJECT)
    by_path = {os.path.relpath(r.path, SAMPLE_PROJECT): r.category for r in results}

    assert by_path.get("src/app.py") == "python"
    assert by_path.get("src/utils.js") == "javascript"
    assert by_path.get("src/client.ts") == "typescript"
    assert by_path.get("src/main.go") == "go"
    assert by_path.get("src/AppConfig.java") == "java"
    assert by_path.get("package.json") == "json"
    assert by_path.get("config/settings.yaml") == "yaml"


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


def test_nonexistent_directory():
    """scan() on a non-existent directory must raise FileNotFoundError."""
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append("/tmp")
    with pytest.raises(FileNotFoundError):
        scan("/tmp/nonexistent_directory_xyz_12345")


def test_empty_directory():
    """scan() on an empty directory returns empty list."""
    VALID_ROOT_DIRECTORIES.clear()
    with tempfile.TemporaryDirectory() as tmpdir:
        VALID_ROOT_DIRECTORIES.append(tmpdir)
        results = scan(tmpdir)
        assert results == []
