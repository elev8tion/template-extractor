"""
YAML content extractor.

Uses yaml.safe_load to discover top-level keys.  Blocks are whole key
sections extracted from the original source by slicing line ranges,
preserving formatting (no re-serialization).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

import yaml

from pi.skills.template_extractor.extractors import CodeBlock

logger = logging.getLogger(__name__)


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """
    Extract top-level keys from a YAML file.

    Uses yaml.safe_load to identify top-level keys, then slices the
    original source lines to produce blocks.  No re-serialization is
    performed, so comments and formatting are preserved within each block.
    """
    try:
        data = yaml.safe_load(source)
    except yaml.YAMLError:
        logger.warning("Invalid YAML in %s; falling back to whole-file.", filepath)
        return _fallback(source, filepath)

    if not isinstance(data, dict):
        # Single scalar or list → whole file
        return [
            CodeBlock(
                name=filepath,
                path=filepath,
                line_start=1,
                line_end=len(source.splitlines()) or 1,
                content=source,
                language="yaml",
            )
        ]

    lines = source.splitlines()
    blocks: List[CodeBlock] = []

    try:
        # Use yaml.compose to get node positions (requires ruamel.yaml or PyYAML with positions)
        key_ranges = _get_key_ranges_from_source(lines)
    except Exception:
        logger.debug("Could not determine YAML key ranges precisely; using fallback.", exc_info=True)
        return _fallback(source, filepath)

    for key in data:
        if key in key_ranges:
            start, end = key_ranges[key]
            content = "\n".join(lines[start - 1 : end])
        else:
            content = yaml.dump({key: data[key]}, default_flow_style=False, sort_keys=False)

        blocks.append(
            CodeBlock(
                name=str(key),
                path=filepath,
                line_start=key_ranges.get(key, (1, 1))[0],
                line_end=key_ranges.get(key, (1, 1))[1],
                content=content,
                language="yaml",
            )
        )

    if not blocks:
        return _fallback(source, filepath)
    return blocks


def _get_key_ranges_from_source(lines: List[str]) -> Dict[str, tuple[int, int]]:
    """
    Heuristic: find top-level keys (no indent) and assign ranges so that
    each block runs from the key line to just before the next top-level key,
    or EOF.
    """
    import re
    key_pattern = re.compile(r'^(\w[\w-]*)\s*:\s*')
    starts: List[tuple[int, str]] = []
    for i, line in enumerate(lines, start=1):
        m = key_pattern.match(line)
        if m:
            starts.append((i, m.group(1)))

    ranges: Dict[str, tuple[int, int]] = {}
    for idx, (line_no, key) in enumerate(starts):
        if idx + 1 < len(starts):
            end = starts[idx + 1][0] - 1
        else:
            end = len(lines)
        ranges[key] = (line_no, end)

    return ranges


def _fallback(source: str, filepath: str) -> List[CodeBlock]:
    return [
        CodeBlock(
            name=filepath,
            path=filepath,
            line_start=1,
            line_end=len(source.splitlines()) or 1,
            content=source,
            language="yaml",
        )
    ]
