"""
Output formatters for template-extractor.

Supports JSON, YAML, and human-readable text formats.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from pi.skills.template_extractor.sanitizer import SanitizedContent

logger = logging.getLogger(__name__)


def format_as_json(
    templates: List[Dict[str, Any]],
    indent: int = 2,
) -> str:
    """Format a list of template dicts as a JSON string."""
    return json.dumps(templates, indent=indent, ensure_ascii=False, default=str)


def format_as_yaml(
    templates: List[Dict[str, Any]],
) -> str:
    """Format a list of template dicts as a YAML string."""
    try:
        import yaml
        return yaml.dump(
            templates,
            allow_unicode=True,
            default_flow_style=False,
            sort_keys=False,
            width=120,
        )
    except ImportError:
        logger.warning("PyYAML not available for YAML output; falling back to JSON.")
        return format_as_json(templates)


def format_as_text(
    templates: List[Dict[str, Any]],
) -> str:
    """Format templates as a human-readable text report."""
    lines: List[str] = []
    lines.append("=" * 72)
    lines.append("TEMPLATE-EXTRACTOR OUTPUT")
    lines.append("=" * 72)
    lines.append("")

    for i, tmpl in enumerate(templates, start=1):
        lines.append(f"[{i}] {tmpl.get('name', 'unnamed')}")
        lines.append(f"    Original: {tmpl.get('original_path', 'unknown')}")
        lines.append(f"    Language: {tmpl.get('language', 'unknown')}")
        placeholders = tmpl.get("placeholders_used", {})
        if placeholders:
            lines.append(f"    Placeholders: {len(placeholders)}")
        lines.append(f"    Description: {tmpl.get('description', '')}")
        lines.append("    Content:")
        content = tmpl.get("sanitized_content", "")
        for cline in content.splitlines()[:20]:
            lines.append(f"      {cline}")
        if content.count("\n") > 20:
            lines.append(f"      ... ({content.count(chr(10)) - 20} more lines)")
        lines.append("")

    lines.append(f"Total templates: {len(templates)}")
    return "\n".join(lines)


def format_summary(
    templates_total: int,
    templates_with_secrets: int,
    templates_without_secrets: int,
    total_placeholders: int,
    total_changes: int,
) -> str:
    """Format a summary of the extraction results for interactive review."""
    lines = [
        "=" * 60,
        "EXTRACTION SUMMARY",
        "=" * 60,
        f"  Total templates extracted : {templates_total}",
        f"  Templates WITH secrets    : {templates_with_secrets}",
        f"  Templates WITHOUT secrets : {templates_without_secrets}",
        f"  Total placeholders used   : {total_placeholders}",
        f"  Total changes made        : {total_changes}",
        "=" * 60,
    ]
    return "\n".join(lines)


def format_diff(original: str, sanitized: str, filepath: str = "") -> str:
    """Produce a unified-diff-like view of sanitization changes."""
    import difflib
    orig_lines = original.splitlines(keepends=True)
    new_lines = sanitized.splitlines(keepends=True)
    diff = difflib.unified_diff(
        orig_lines,
        new_lines,
        fromfile=f"a/{filepath}" if filepath else "a/original",
        tofile=f"b/{filepath}" if filepath else "b/sanitized",
        lineterm="",
    )
    return "\n".join(diff)
