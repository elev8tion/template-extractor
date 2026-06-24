"""
JSON content extractor.

Extracts each top-level key as a named block containing its subtree.
Does not use tree-sitter; uses json.loads instead.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List

from pi.skills.template_extractor.extractors import CodeBlock

logger = logging.getLogger(__name__)


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """
    Extract top-level keys from a JSON file as named code blocks.

    The content of each block is the JSON representation of the key's subtree,
    pretty-printed.  If the file is not valid JSON, fall back to whole-file.
    """
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        logger.warning("Invalid JSON in %s; falling back to whole-file.", filepath)
        return _fallback(source, filepath)

    if not isinstance(data, dict):
        # JSON array or scalar – return whole file
        blocks = [
            CodeBlock(
                name=filepath,
                path=filepath,
                line_start=1,
                line_end=len(source.splitlines()) or 1,
                content=source,
                language="json",
            )
        ]
        return blocks

    lines = source.splitlines()
    blocks: List[CodeBlock] = []

    for key, value in data.items():
        # Find the approximate line range for this key
        line_start, line_end = _find_key_range(lines, key)
        content = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)
        blocks.append(
            CodeBlock(
                name=key,
                path=filepath,
                line_start=line_start,
                line_end=line_end,
                content=content,
                language="json",
            )
        )

    if not blocks:
        return _fallback(source, filepath)
    return blocks


def _find_key_range(lines: List[str], key: str) -> tuple[int, int]:
    """Heuristically find the line range of a top-level JSON key."""
    import re
    pattern = re.compile(rf'^\s*"{re.escape(key)}"\s*:')
    start = 1
    for i, line in enumerate(lines, start=1):
        if pattern.search(line):
            start = i
            break
    # Estimate end: find the next top-level key or end of object
    end_pattern = re.compile(r'^\s*"')
    end = len(lines)
    for i in range(start, len(lines)):
        line = lines[i]
        if end_pattern.match(line) and i + 1 > start:
            end = i
            break
    return start, end


def _fallback(source: str, filepath: str) -> List[CodeBlock]:
    return [
        CodeBlock(
            name=filepath,
            path=filepath,
            line_start=1,
            line_end=len(source.splitlines()) or 1,
            content=source,
            language="json",
        )
    ]
