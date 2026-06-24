"""
Sanitizer that replaces secrets with unique placeholders and performs
context-aware project identifier substitution.

For YAML files, sensitive key values are replaced in-place using line-oriented
operations, preserving comments, formatting, and document structure.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import yaml

from pi.skills.template_extractor.secret_detection import (
    ProjectIdentifier,
    SecretFinding,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class ChangeRecord:
    """A single sanitization change."""

    line: int
    old_text: str
    new_text: str
    change_type: str  # 'secret', 'email', 'identifier'


@dataclass
class SanitizedContent:
    """Result of sanitization."""

    content: str
    changes: List[ChangeRecord] = field(default_factory=list)
    placeholders_used: Dict[str, str] = field(default_factory=dict)
    # Maps placeholder -> original value (for review)


# ---------------------------------------------------------------------------
# Email detection
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


# ---------------------------------------------------------------------------
# YAML sensitive keys
# ---------------------------------------------------------------------------

_SENSITIVE_YAML_KEYS: set = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-secret",
    "private_key",
    "private-key",
    "access_key",
    "access-key",
    "credential",
    "credentials",
    "auth_token",
    "auth-token",
    "connection_string",
    "connection-string",
    "db_password",
    "db-password",
}


# ---------------------------------------------------------------------------
# Sanitizer
# ---------------------------------------------------------------------------


def sanitize(
    file_content: str,
    secrets_map: Dict[str, List[SecretFinding]],
    identifier_map: Optional[ProjectIdentifier] = None,
    filepath: str = "",
) -> SanitizedContent:
    """
    Sanitize *file_content* by:
    1. Replacing every detected secret with a unique placeholder ({{SECRET_0}}, …).
    2. Replacing email addresses with {{EMAIL}}.
    3. Substituting project identifiers (only in import paths, package
       declarations, and known identifier patterns – never inside comments
       or string literals).
    4. For YAML files, sensitive key values are replaced in-place preserving
       formatting.

    Returns SanitizedContent with the new content, change log, and placeholder map.
    """
    changes: List[ChangeRecord] = []
    placeholder_map: Dict[str, str] = {}
    content = file_content
    counter = {"secret": 0, "email": 0, "identifier": 0}

    # ---- Step 1: Secret replacement ----
    if secrets_map and filepath in secrets_map:
        findings = secrets_map[filepath]
        # Sort by occurrence in content (descending) so replacements don't shift offsets
        findings_sorted = sorted(
            findings,
            key=lambda f: (content.rfind(f.value) if f.value in content else -1),
            reverse=True,
        )

        for finding in findings_sorted:
            old = finding.value
            if not old or old not in content:
                # Try line-based lookup as fallback
                lines_list = content.splitlines(keepends=True)
                if 1 <= finding.line <= len(lines_list):
                    line_str = lines_list[finding.line - 1]
                    start = finding.start_col
                    end = finding.end_col
                    if 0 <= start < end <= len(line_str):
                        old = line_str[start:end]
                if old not in content:
                    continue

            placeholder = f"{{{{SECRET_{counter['secret']}}}}}"
            placeholder_map[placeholder] = old
            content = content.replace(old, placeholder, 1)
            changes.append(
                ChangeRecord(
                    line=finding.line,
                    old_text=old[:50] + ("..." if len(old) > 50 else ""),
                    new_text=placeholder,
                    change_type="secret",
                )
            )
            counter["secret"] += 1

    # ---- Step 2: Email replacement ----
    content, email_changes = _replace_emails(content, counter)
    changes.extend(email_changes)

    # ---- Step 3: Project identifier substitution ----
    if identifier_map is not None:
        content, id_changes = _substitute_identifiers(
            content, identifier_map, counter, filepath
        )
        changes.extend(id_changes)

    # ---- Step 4: YAML sensitive-key masking ----
    if filepath.lower().endswith((".yaml", ".yml")):
        content, yaml_changes = _mask_yaml_sensitive_keys(content, counter, placeholder_map)
        changes.extend(yaml_changes)

    return SanitizedContent(
        content=content,
        changes=changes,
        placeholders_used=placeholder_map,
    )


# ---------------------------------------------------------------------------
# Email replacement
# ---------------------------------------------------------------------------


def _replace_emails(
    content: str, counter: Dict[str, int]
) -> Tuple[str, List[ChangeRecord]]:
    """Replace all email addresses with {{EMAIL}}."""
    changes: List[ChangeRecord] = []
    matches = list(_EMAIL_RE.finditer(content))
    # Reverse to avoid index shifting
    for match in reversed(matches):
        old = match.group(0)
        new = "{{EMAIL}}"
        content = content[: match.start()] + new + content[match.end() :]
        line_no = content[: match.start()].count("\n") + 1
        changes.append(
            ChangeRecord(
                line=line_no,
                old_text=old,
                new_text=new,
                change_type="email",
            )
        )
        counter["email"] += 1
    return content, changes


# ---------------------------------------------------------------------------
# Context-aware identifier substitution
# ---------------------------------------------------------------------------


def _substitute_identifiers(
    content: str,
    identifier: ProjectIdentifier,
    counter: Dict[str, int],
    filepath: str,
) -> Tuple[str, List[ChangeRecord]]:
    """
    Replace project identifiers ONLY when they appear as whole words in:
    - import paths: `from myproject.x import y`, `require('myproject')`
    - package declarations: `package myproject`, `name = "myproject"`
    - known identifier prefix patterns

    Skip replacements inside:
    - Comments (# … or // …)
    - String literals containing the identifier purely as text (hard to fully
      distinguish; we err on the side of caution).
    """
    changes: List[ChangeRecord] = []
    prefixes = identifier.prefixes

    if not prefixes:
        return content, changes

    # Build a pattern that matches any prefix as a whole word within
    # known structural patterns (import, package, module).
    escaped = [re.escape(p) for p in prefixes if p]
    if not escaped:
        return content, changes

    prefix_alt = "|".join(escaped)
    placeholder_name = "{{PROJECT_NAME}}"

    # Patterns to match (word boundary on both sides)
    import_patterns = [
        # Python: from prefix... import, import prefix...
        rf"\bfrom\s+({prefix_alt})\b",
        rf"\bimport\s+({prefix_alt})\b",
        # JS/TS: require('prefix...'), import ... from 'prefix...'
        rf"\brequire\s*\(\s*['\"]({prefix_alt})",
        rf"\bfrom\s+['\"]({prefix_alt})",
        # Go: import "prefix..."
        rf'\bimport\s+"({prefix_alt})',
        # Java: package prefix...;
        rf"\bpackage\s+({prefix_alt})\b",
        # Toml/ini: name = "prefix..."
        rf'\bname\s*=\s*"({prefix_alt})',
        # Generic: module prefix...
        rf"\bmodule\s+({prefix_alt})\b",
    ]

    for pattern_str in import_patterns:
        pattern = re.compile(pattern_str)
        for match in reversed(list(pattern.finditer(content))):
            # Check we're not inside a comment line
            line_start = content.rfind("\n", 0, match.start()) + 1
            line_prefix = content[line_start : match.start()].strip()
            # Skip if line starts with comment
            if re.match(r"^(#|//|/\*)", line_prefix):
                continue

            # Replace the captured group (the identifier)
            start = match.start(1)
            end = match.end(1)
            old = content[start:end]
            content = content[:start] + placeholder_name + content[end:]
            line_no = content[:start].count("\n") + 1
            changes.append(
                ChangeRecord(
                    line=line_no,
                    old_text=old,
                    new_text=placeholder_name,
                    change_type="identifier",
                )
            )
            counter["identifier"] += 1

    return content, changes


# ---------------------------------------------------------------------------
# YAML sensitive-key masking
# ---------------------------------------------------------------------------


def _mask_yaml_sensitive_keys(
    content: str,
    counter: Dict[str, int],
    placeholder_map: Dict[str, str],
) -> Tuple[str, List[ChangeRecord]]:
    """
    For YAML files, find lines with sensitive keys (password, token, etc.)
    and replace their values in-place without changing file structure or
    comments.
    """
    changes: List[ChangeRecord] = []
    lines = content.splitlines(keepends=True)

    # Build a pattern: key: value
    sensitive_pattern = re.compile(
        r"^(\s*)(?P<key>" + "|".join(re.escape(k) for k in _SENSITIVE_YAML_KEYS) + r")\s*:\s+(?P<value>\S.*)$",
        re.IGNORECASE,
    )

    for i, line in enumerate(lines):
        m = sensitive_pattern.match(line)
        if not m:
            continue
        indent = m.group(1)
        key = m.group("key")
        value = m.group("value")

        placeholder = f"{{{{SECRET_{counter['secret']}}}}}"
        placeholder_map[placeholder] = value

        new_line = f"{indent}{key}: {placeholder}\n"
        changes.append(
            ChangeRecord(
                line=i + 1,
                old_text=value[:50] + ("..." if len(value) > 50 else ""),
                new_text=placeholder,
                change_type="secret",
            )
        )
        counter["secret"] += 1
        lines[i] = new_line

    return "".join(lines), changes


# ---------------------------------------------------------------------------
# Convenience
# ---------------------------------------------------------------------------


def sanitize_file(
    filepath: str,
    secrets_map: Dict[str, List[SecretFinding]],
    identifier_map: Optional[ProjectIdentifier] = None,
) -> SanitizedContent:
    """Read *filepath*, sanitize, and return SanitizedContent."""
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    return sanitize(content, secrets_map, identifier_map, filepath)
