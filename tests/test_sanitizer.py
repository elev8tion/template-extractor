"""
Tests for sanitizer.py

Covers:
- Secret replacement with unique placeholders
- Email replacement with {{EMAIL}}
- Context-aware identifier substitution (only in import paths, not comments)
- YAML line-preserving substitution for sensitive keys
- Original content never mutated
- Change log accuracy
"""

from __future__ import annotations

import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../..")))

from pi.skills.template_extractor.sanitizer import (
    ChangeRecord,
    ProjectIdentifier,
    SanitizedContent,
    SecretFinding,
    _mask_yaml_sensitive_keys,
    _replace_emails,
    _substitute_identifiers,
    sanitize,
    sanitize_file,
)


# ---------------------------------------------------------------------------
# Secret replacement
# ---------------------------------------------------------------------------


def test_sanitize_replaces_secret_with_placeholder():
    """A detected secret should be replaced with a {{SECRET_N}} placeholder."""
    secrets_map = {
        "test.py": [
            SecretFinding(
                file_path="test.py",
                line=1,
                start_col=6,
                end_col=24,
                secret_type="api_key",
                value="sk-abcdef123456",
                context="key = sk-abcdef123456",
            )
        ]
    }
    content = "key = sk-abcdef123456"
    result = sanitize(content, secrets_map, filepath="test.py")

    assert "sk-abcdef123456" not in result.content
    assert "{{SECRET_0}}" in result.content
    assert len(result.placeholders_used) == 1
    assert "{{SECRET_0}}" in result.placeholders_used
    assert result.placeholders_used["{{SECRET_0}}"] == "sk-abcdef123456"


def test_sanitize_multiple_secrets_unique_placeholders():
    """Each secret gets a unique placeholder."""
    secrets_map = {
        "test.py": [
            SecretFinding("test.py", 1, 6, 12, "api_key", "abc123", "key = abc123"),
            SecretFinding("test.py", 2, 12, 18, "password", "xyz789", "pwd = xyz789"),
        ]
    }
    content = "key = abc123\npwd = xyz789"
    result = sanitize(content, secrets_map, filepath="test.py")

    assert "{{SECRET_0}}" in result.content
    assert "{{SECRET_1}}" in result.content
    # Both original values should not appear
    assert "abc123" not in result.content
    assert "xyz789" not in result.content
    # Placeholder map should have both values
    assert len(result.placeholders_used) == 2
    placeholder_values = list(result.placeholders_used.values())
    assert "abc123" in placeholder_values
    assert "xyz789" in placeholder_values


def test_sanitize_no_secrets_returns_unchanged():
    """Content with no secrets should be returned unchanged (minus email/identifiers)."""
    secrets_map: dict = {}
    content = "print('hello world')"
    result = sanitize(content, secrets_map, filepath="test.py")
    assert "hello world" in result.content


# ---------------------------------------------------------------------------
# Email replacement
# ---------------------------------------------------------------------------


def test_email_replacement():
    """Emails are replaced with {{EMAIL}}."""
    content = "Contact us at support@example.com or admin@test.org"
    new_content, changes = _replace_emails(content, {"email": 0})

    assert "support@example.com" not in new_content
    assert "admin@test.org" not in new_content
    assert new_content.count("{{EMAIL}}") == 2
    assert len(changes) == 2
    for c in changes:
        assert c.change_type == "email"


def test_email_in_sanitize():
    """Full sanitize() should also replace emails."""
    content = "email: user@domain.com\nkey=abc123"
    secrets_map = {
        "test.txt": [
            SecretFinding("test.txt", 2, 4, 10, "api_key", "abc123", "key=abc123"),
        ]
    }
    result = sanitize(content, secrets_map, filepath="test.txt")
    assert "user@domain.com" not in result.content
    assert "{{EMAIL}}" in result.content


# ---------------------------------------------------------------------------
# Context-aware identifier substitution
# ---------------------------------------------------------------------------


def test_identifier_in_import_path():
    """Project name in import paths should be replaced."""
    identifier = ProjectIdentifier(
        name="myproject",
        prefixes=["myproject", "my_project"],
        root_directory_name="myproject",
    )
    content = "from myproject.utils import helper\nimport myproject.core"
    new_content, changes = _substitute_identifiers(
        content, identifier, {"identifier": 0}, "test.py"
    )

    assert "myproject.utils" not in new_content or "{{PROJECT_NAME}}" in new_content


def test_identifier_not_in_comments():
    """Project name inside comments should NOT be replaced."""
    identifier = ProjectIdentifier(
        name="myproject",
        prefixes=["myproject"],
        root_directory_name="myproject",
    )
    content = "# This is from myproject\nfrom myproject.utils import helper"
    new_content, _ = _substitute_identifiers(
        content, identifier, {"identifier": 0}, "test.py"
    )

    # The comment line should still have "myproject"
    assert "# This is from myproject" in new_content


def test_identifier_in_require():
    """Project name in require() calls should be replaced."""
    identifier = ProjectIdentifier(
        name="my-lib",
        prefixes=["my-lib", "my_lib"],
        root_directory_name="my-lib",
    )
    content = "const x = require('my-lib')\nimport {fn} from 'my-lib/utils'"
    new_content, changes = _substitute_identifiers(
        content, identifier, {"identifier": 0}, "test.js"
    )

    assert len(changes) > 0


def test_identifier_no_prefixes_no_changes():
    """With no prefixes, no substitutions are made."""
    identifier = ProjectIdentifier(name="", prefixes=[], root_directory_name="")
    content = "from myproject import x"
    new_content, changes = _substitute_identifiers(
        content, identifier, {"identifier": 0}, "test.py"
    )
    assert changes == []
    assert new_content == content


# ---------------------------------------------------------------------------
# YAML sensitive-key masking
# ---------------------------------------------------------------------------


def test_yaml_password_masking():
    """Sensitive YAML keys like 'password' have values replaced."""
    content = "database:\n  host: localhost\n  password: super_secret_123!"
    new_content, changes = _mask_yaml_sensitive_keys(content, {"secret": 0}, {})

    assert "super_secret_123!" not in new_content
    assert "{{SECRET_" in new_content
    assert len(changes) == 1
    assert changes[0].change_type == "secret"


def test_yaml_token_masking():
    """'token' key in YAML has value replaced."""
    content = "api:\n  token: abc-def-ghi-123456"
    new_content, changes = _mask_yaml_sensitive_keys(content, {"secret": 0}, {})

    assert "abc-def-ghi-123456" not in new_content
    assert "{{SECRET_" in new_content


def test_yaml_comments_preserved_after_masking():
    """Comments in YAML must survive sensitive-key masking."""
    content = (
        "# Application configuration\n"
        "server:\n"
        "  password: oldpass\n"
        "  # Important comment\n"
        "  port: 8080\n"
    )
    new_content, changes = _mask_yaml_sensitive_keys(content, {"secret": 0}, {})

    assert "# Application configuration" in new_content
    assert "# Important comment" in new_content
    assert "port: 8080" in new_content
    assert "oldpass" not in new_content


def test_yaml_formatting_preserved():
    """YAML indentation and structure is preserved after masking."""
    content = "database:\n  host: db.example.com\n  password: secret123\n  port: 5432\n"
    new_content, _ = _mask_yaml_sensitive_keys(content, {"secret": 0}, {})

    assert "host: db.example.com" in new_content
    assert "port: 5432" in new_content
    assert "password:" in new_content
    assert "secret123" not in new_content


def test_sanitize_yaml_file():
    """Full sanitize() on a YAML file masks sensitive keys."""
    content = "api_key: sk-abcdef\ndatabase:\n  password: dbpass"
    secrets_map = {
        "test.yaml": [
            SecretFinding("test.yaml", 1, 9, 18, "api_key", "sk-abcdef", "api_key: sk-abcdef"),
        ]
    }
    result = sanitize(content, secrets_map, filepath="test.yaml")

    assert "dbpass" not in result.content
    assert "sk-abcdef" not in result.content


# ---------------------------------------------------------------------------
# Original content preservation
# ---------------------------------------------------------------------------


def test_original_content_not_mutated():
    """sanitize() must NOT mutate the original string."""
    original = "password = secret123"
    content = original  # same object
    secrets_map = {
        "test.py": [
            SecretFinding("test.py", 1, 11, 20, "password", "secret123", original),
        ]
    }
    result = sanitize(content, secrets_map, filepath="test.py")
    # Original should still be "password = secret123" (strings are immutable in Python,
    # but we check to make sure the function doesn't do something weird)
    assert original == "password = secret123"
    assert result.content != original


# ---------------------------------------------------------------------------
# Change log
# ---------------------------------------------------------------------------


def test_changes_recorded():
    """Each replacement generates a ChangeRecord."""
    secrets_map = {
        "test.py": [
            SecretFinding("test.py", 1, 6, 12, "api_key", "abc123", "key = abc123"),
        ]
    }
    result = sanitize("key = abc123", secrets_map, filepath="test.py")
    assert len(result.changes) >= 1
    change = result.changes[0]
    assert change.change_type == "secret"
    assert "abc123" in change.old_text or change.old_text == "abc123"
    assert "{{SECRET_" in change.new_text


def test_changes_include_emails():
    """Email replacements generate ChangeRecords."""
    content = "Contact: user@test.com"
    result = sanitize(content, {}, filepath="test.txt")
    email_changes = [c for c in result.changes if c.change_type == "email"]
    assert len(email_changes) >= 1


# ---------------------------------------------------------------------------
# sanitize_file convenience
# ---------------------------------------------------------------------------


def test_sanitize_file():
    """sanitize_file reads and sanitizes a real file."""
    with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as f:
        f.write("API_KEY = 'test-secret-value-123'")
        path = f.name

    try:
        secrets_map = {
            path: [
                SecretFinding(
                    path, 1, 10, 30, "api_key", "test-secret-value-123", "API_KEY = 'test-secret-value-123'"
                ),
            ]
        }
        result = sanitize_file(path, secrets_map)
        assert "test-secret-value-123" not in result.content
        assert "{{SECRET_" in result.content
    finally:
        os.unlink(path)


# ---------------------------------------------------------------------------
# SanitizedContent structure
# ---------------------------------------------------------------------------


def test_sanitized_content_attributes():
    """SanitizedContent has all required fields."""
    sc = SanitizedContent(
        content="sanitized",
        changes=[],
        placeholders_used={"{{SECRET_0}}": "orig"},
    )
    assert sc.content == "sanitized"
    assert sc.changes == []
    assert sc.placeholders_used == {"{{SECRET_0}}": "orig"}


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


def test_empty_content():
    """sanitize() on empty content returns empty SanitizedContent."""
    result = sanitize("", {}, filepath="empty.py")
    assert result.content == ""
    assert result.changes == []
    assert result.placeholders_used == {}


def test_secret_at_very_start():
    """Secret at position 0 is handled."""
    content = "abcdefghijklmnop"  # 16 chars
    secrets_map = {
        "test.txt": [
            SecretFinding("test.txt", 1, 0, 16, "entropy", content, content),
        ]
    }
    result = sanitize(content, secrets_map, filepath="test.txt")
    assert result.content == "{{SECRET_0}}"


def test_secret_at_very_end():
    """Secret at end of content is handled."""
    prefix = "key = "
    secret = "abcdefghijklmnop"
    content = prefix + secret
    secrets_map = {
        "test.txt": [
            SecretFinding("test.txt", 1, len(prefix), len(content), "entropy", secret, content),
        ]
    }
    result = sanitize(content, secrets_map, filepath="test.txt")
    assert result.content == prefix + "{{SECRET_0}}"


def test_no_secrets_map_key():
    """When filepath not in secrets_map, no secret replacements happen."""
    content = "API_KEY = 'real-secret'"
    result = sanitize(content, {}, filepath="other_file.py")
    assert "real-secret" in result.content
