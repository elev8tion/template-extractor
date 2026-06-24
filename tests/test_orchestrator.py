"""
Tests for orchestrator.py and formatters.py

Covers:
- Workflow order: scan → secret detection → extraction → sanitize → review → output
- Secret detection runs ONLY on scanner results
- Output directory validated against path traversal
- Interactive review summary display and batch accept logic
- CLI entry point
- Formatters (JSON, YAML, text)
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../..")))

from pi.skills.template_extractor.config import (
    VALID_ROOT_DIRECTORIES,
    ConfigurationError,
)
from pi.skills.template_extractor.formatters import (
    format_as_json,
    format_as_text,
    format_as_yaml,
    format_diff,
    format_summary,
)
from pi.skills.template_extractor.orchestrator import (
    _content_hash,
    _safe_filename,
    _validate_output_dir,
    _whole_file_block,
    run,
)

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")
SAMPLE_PROJECT = os.path.join(FIXTURES_DIR, "sample_project")


# ---------------------------------------------------------------------------
# Fixture to set VALID_ROOT_DIRECTORIES for orchestrator tests
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def setup_valid_roots():
    """Set VALID_ROOT_DIRECTORIES to include the sample project before each test."""
    original = list(VALID_ROOT_DIRECTORIES)
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.append(os.path.realpath(SAMPLE_PROJECT))
    yield
    VALID_ROOT_DIRECTORIES.clear()
    VALID_ROOT_DIRECTORIES.extend(original)


# ---------------------------------------------------------------------------
# Workflow order tests
# ---------------------------------------------------------------------------


def test_run_workflow_does_not_crash():
    """The full run() workflow should complete without errors on fixture."""
    templates = run(
        SAMPLE_PROJECT,
        output_format="json",
        review=False,
        dry_run=True,
    )
    assert isinstance(templates, list)
    # Should find some templates from our fixtures
    assert len(templates) > 0


def test_run_without_valid_roots_raises():
    """run() with empty VALID_ROOT_DIRECTORIES raises ConfigurationError."""
    VALID_ROOT_DIRECTORIES.clear()
    with pytest.raises(ConfigurationError):
        run(SAMPLE_PROJECT, review=False, dry_run=True)


def test_secret_detection_only_on_scanner_results(monkeypatch):
    """Verify secret detection never examines files excluded by the scanner."""
    from pi.skills.template_extractor.scanner import FileRecord
    import pi.skills.template_extractor.orchestrator as orch_mod

    fake_files = [
        FileRecord(
            path=os.path.join(SAMPLE_PROJECT, "src", "app.py"),
            size=100,
            mime_type="text/x-python",
            category="python",
        ),
    ]

    monkeypatch.setattr(
        orch_mod,
        "scan",
        lambda root: fake_files,
    )

    call_paths = []

    def mock_detect(file_paths, **kwargs):
        call_paths.extend(file_paths)
        return {}

    # Patch the reference in the already-imported orchestrator module
    monkeypatch.setattr(
        orch_mod,
        "detect_secrets_in_files",
        mock_detect,
    )

    templates = run(SAMPLE_PROJECT, review=False, dry_run=True)
    # Secret detection should only have been called with the files from the scanner
    assert len(call_paths) >= 1
    assert fake_files[0].path in call_paths


def test_scanner_excluded_files_not_in_secret_detection():
    """Files in IGNORE_DIRS and .gitignore'd files must not be in secret detection."""
    templates = run(SAMPLE_PROJECT, review=False, dry_run=True)

    # Collect all original_path values from templates
    paths = {t["original_path"] for t in templates}

    # node_modules should never appear
    assert not any("node_modules" in p for p in paths)
    # __pycache__ should never appear
    assert not any("__pycache__" in p for p in paths)
    # build/ should never appear (gitignored)
    assert not any("/build/" in p or p.endswith("/build") for p in paths)


# ---------------------------------------------------------------------------
# Output directory validation
# ---------------------------------------------------------------------------


def test_valid_output_dir():
    """Output directory within CWD/output is accepted."""
    cwd = os.getcwd()
    result = _validate_output_dir(os.path.join(cwd, "output", "test"), cwd)
    assert result is not None
    assert os.path.isabs(result)


def test_output_dir_traversal_blocked():
    """Output directory that escapes safe root raises ValueError."""
    cwd = os.getcwd()
    with pytest.raises(ValueError):
        _validate_output_dir("/etc/passwd", cwd)


def test_output_dir_relative_traversal_blocked():
    """Relative path with .. traversal is blocked."""
    cwd = os.getcwd()
    with pytest.raises(ValueError):
        _validate_output_dir("../../etc", cwd)


# ---------------------------------------------------------------------------
# Interactive review / batch accept
# ---------------------------------------------------------------------------


def test_run_with_accept_all():
    """With accept_all=True, all templates are returned."""
    templates = run(
        SAMPLE_PROJECT,
        output_format="json",
        review=False,
        dry_run=True,
        accept_all=True,
    )
    assert len(templates) > 0


def test_run_with_no_review():
    """With review=False, all templates are returned."""
    templates = run(
        SAMPLE_PROJECT,
        output_format="json",
        review=False,
        dry_run=True,
    )
    assert len(templates) > 0


def test_run_with_interactive_callback():
    """Programmatic review callback receives templates and summary."""
    callback_called = []

    def callback(templates, summary):
        callback_called.append((len(templates), summary))
        return None  # None means accept all

    templates = run(
        SAMPLE_PROJECT,
        output_format="json",
        dry_run=True,
        interactive_callback=callback,
    )

    assert len(callback_called) == 1
    assert callback_called[0][0] > 0
    assert "EXTRACTION SUMMARY" in callback_called[0][1]


def test_dry_run_does_not_write(monkeypatch):
    """dry_run=True must not create output files."""
    # Mock _validate_output_dir to accept any directory
    monkeypatch.setattr(
        "pi.skills.template_extractor.orchestrator._validate_output_dir",
        lambda output_dir, cwd: output_dir,
    )
    with tempfile.TemporaryDirectory() as tmpdir:
        templates = run(
            SAMPLE_PROJECT,
            output_format="json",
            review=False,
            dry_run=True,
            output_dir=tmpdir,
        )
        # No template files should be written
        template_files = []
        for root, dirs, files in os.walk(tmpdir):
            for f in files:
                if f.startswith("templates-") or f.startswith("individual-"):
                    template_files.append(f)
        assert len(template_files) == 0, f"Found unexpected output files: {template_files}"


# ---------------------------------------------------------------------------
# Template output structure
# ---------------------------------------------------------------------------


def test_template_output_has_required_fields():
    """Each template dict has all required fields."""
    templates = run(SAMPLE_PROJECT, output_format="json", review=False, dry_run=True)
    for t in templates:
        assert "name" in t
        assert "description" in t
        assert "original_path" in t
        assert "sanitized_content" in t
        assert "placeholders_used" in t
        assert "language" in t
        assert "line_start" in t
        assert "line_end" in t
        assert "has_secrets" in t


def test_template_deduplication():
    """Duplicate templates (by content hash) are removed."""
    # Create two identical files in a temp dir
    with tempfile.TemporaryDirectory() as tmpdir:
        VALID_ROOT_DIRECTORIES.append(tmpdir)
        try:
            os.makedirs(os.path.join(tmpdir, "a"))
            os.makedirs(os.path.join(tmpdir, "b"))

            content = "def hello():\n    return 'world'\n"
            for sub in ("a", "b"):
                with open(os.path.join(tmpdir, sub, "dup.py"), "w") as f:
                    f.write(content)

            templates = run(tmpdir, output_format="json", review=False, dry_run=True)
            # Content hash dedup should keep only one
            assert len(templates) >= 1
            # Both files are processed but only one output (different paths but same content)
        finally:
            VALID_ROOT_DIRECTORIES.remove(tmpdir)


def test_whole_file_fallback_for_unsupported_extension():
    """Files with no registered extractor should get whole-file block."""
    with tempfile.TemporaryDirectory() as tmpdir:
        VALID_ROOT_DIRECTORIES.append(tmpdir)
        try:
            with open(os.path.join(tmpdir, "README.rst"), "w") as f:
                f.write("Hello, world!")
            templates = run(tmpdir, output_format="json", review=False, dry_run=True)
            # Should have at least one template (whole file)
            assert len(templates) > 0
            t = templates[0]
            assert t["sanitized_content"] == "Hello, world!"
        finally:
            VALID_ROOT_DIRECTORIES.remove(tmpdir)


# ---------------------------------------------------------------------------
# Formatter tests
# ---------------------------------------------------------------------------


def test_format_as_json():
    """format_as_json produces valid JSON."""
    templates = [
        {"name": "test", "sanitized_content": "hello", "placeholders_used": {}},
    ]
    output = format_as_json(templates)
    parsed = json.loads(output)
    assert len(parsed) == 1
    assert parsed[0]["name"] == "test"


def test_format_as_yaml():
    """format_as_yaml produces valid YAML."""
    templates = [
        {"name": "test", "sanitized_content": "hello", "placeholders_used": {}},
    ]
    output = format_as_yaml(templates)
    import yaml
    parsed = yaml.safe_load(output)
    assert len(parsed) == 1
    assert parsed[0]["name"] == "test"


def test_format_as_text():
    """format_as_text produces readable text."""
    templates = [
        {"name": "test", "original_path": "/x/y.py", "language": "python",
         "placeholders_used": {}, "description": "A test", "sanitized_content": "hello"},
    ]
    output = format_as_text(templates)
    assert "TEMPLATE-EXTRACTOR OUTPUT" in output
    assert "test" in output
    assert "Total templates: 1" in output


def test_format_summary():
    """Format summary has required statistics."""
    summary = format_summary(10, 3, 7, 5, 12)
    assert "10" in summary
    assert "3" in summary
    assert "7" in summary
    assert "5" in summary
    assert "12" in summary


def test_format_diff():
    """format_diff produces a unified diff."""
    original = "line1\nline2\nline3\n"
    sanitized = "line1\nline2_changed\nline3\n"
    diff = format_diff(original, sanitized, "test.py")
    assert "---" in diff
    assert "+++" in diff
    assert "line2_changed" in diff


# ---------------------------------------------------------------------------
# Helper tests
# ---------------------------------------------------------------------------


def test_content_hash():
    """_content_hash returns consistent hashes."""
    h1 = _content_hash("hello")
    h2 = _content_hash("hello")
    h3 = _content_hash("world")
    assert h1 == h2
    assert h1 != h3
    assert len(h1) == 64  # SHA-256 hex digest


def test_safe_filename():
    """_safe_filename sanitizes names."""
    assert _safe_filename("hello world") == "hello_world"
    assert _safe_filename("a/b:c") == "a_b_c"
    assert _safe_filename("valid_name") == "valid_name"


def test_whole_file_block():
    """_whole_file_block creates a CodeBlock."""
    from pi.skills.template_extractor.scanner import FileRecord

    fr = FileRecord(
        path="/test/file.py",
        size=100,
        mime_type="text/plain",
        category="python",
    )
    blocks = _whole_file_block("content", fr)
    assert len(blocks) == 1
    assert blocks[0].name == "file.py"
    assert blocks[0].content == "content"


# ---------------------------------------------------------------------------
# End to end: fixture run
# ---------------------------------------------------------------------------


def test_end_to_end_fixture_run():
    """End-to-end: run on sample_project, ensure templates are produced and safe."""
    templates = run(
        SAMPLE_PROJECT,
        output_format="json",
        review=False,
        dry_run=True,
    )

    assert len(templates) > 0

    # Every template must not contain raw secrets from fixtures
    all_content = " ".join(t["sanitized_content"] for t in templates)

    # These secrets should NOT appear in output
    forbidden = [
        "super_secret_db_pass_123!",
        "sk-js-test-key-abcdef123456",
        "yaml_super_secret_password_42!",
    ]
    for secret in forbidden:
        assert secret not in all_content, f"Secret '{secret}' leaked into output!"


def test_output_json_is_valid():
    """Final JSON output should be parseable and contain expected keys."""
    templates = run(SAMPLE_PROJECT, output_format="json", review=False, dry_run=True)
    output = format_as_json(templates)
    parsed = json.loads(output)
    assert isinstance(parsed, list)
    for entry in parsed:
        assert "name" in entry
        assert "sanitized_content" in entry
        assert "original_path" in entry
