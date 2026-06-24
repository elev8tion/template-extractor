"""
Python content extractor using tree-sitter.

Extracts top-level function and class definitions.
"""

from __future__ import annotations

import logging
from typing import List

from pi.skills.template_extractor.extractors import CodeBlock

logger = logging.getLogger(__name__)

_TS_PARSER = None


def _get_parser():
    """Lazy-init the tree-sitter Python parser."""
    global _TS_PARSER
    if _TS_PARSER is not None:
        return _TS_PARSER
    try:
        import tree_sitter_python  # type: ignore[import-untyped]
        from tree_sitter import Language, Parser  # type: ignore[import-untyped]
    except ImportError:
        logger.warning(
            "tree-sitter or tree-sitter-python not available; "
            "Python extraction will fall back to whole-file."
        )
        return None
    lang = Language(tree_sitter_python.language())
    parser = Parser(lang)
    _TS_PARSER = parser
    return _TS_PARSER


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """
    Extract top-level function and class blocks from Python source.
    Falls back to returning the whole file as a single block.
    """
    parser = _get_parser()
    if parser is None:
        return _fallback(source, filepath)

    try:
        tree = parser.parse(bytes(source, "utf-8"))
    except Exception:
        logger.warning("Tree-sitter parse failed for %s", filepath, exc_info=True)
        return _fallback(source, filepath)

    lines = source.splitlines()
    blocks: List[CodeBlock] = []
    root = tree.root_node

    for child in root.children:
        if child.type == "function_definition":
            name_node = child.child_by_field_name("name")
            name = name_node.text.decode("utf-8") if name_node is not None else "unknown_function"
            line_start = child.start_point[0] + 1
            line_end = child.end_point[0] + 1
            content = "\n".join(lines[child.start_point[0] : child.end_point[0] + 1])
            blocks.append(
                CodeBlock(
                    name=name,
                    path=filepath,
                    line_start=line_start,
                    line_end=line_end,
                    content=content,
                    language="python",
                )
            )
        elif child.type == "class_definition":
            name_node = child.child_by_field_name("name")
            name = name_node.text.decode("utf-8") if name_node is not None else "unknown_class"
            line_start = child.start_point[0] + 1
            line_end = child.end_point[0] + 1
            content = "\n".join(lines[child.start_point[0] : child.end_point[0] + 1])
            blocks.append(
                CodeBlock(
                    name=name,
                    path=filepath,
                    line_start=line_start,
                    line_end=line_end,
                    content=content,
                    language="python",
                )
            )
        elif child.type == "decorated_definition":
            # Decorated function or class – unwrap
            inner = child.children[-1] if child.children else None
            if inner is not None and inner.type in (
                "function_definition",
                "class_definition",
            ):
                name_node = inner.child_by_field_name("name")
                name = name_node.text.decode("utf-8") if name_node is not None else "unknown_decorated"
                line_start = child.start_point[0] + 1
                line_end = child.end_point[0] + 1
                content = "\n".join(lines[child.start_point[0] : child.end_point[0] + 1])
                blocks.append(
                    CodeBlock(
                        name=name,
                        path=filepath,
                        line_start=line_start,
                        line_end=line_end,
                        content=content,
                        language="python",
                    )
                )

    if not blocks:
        return _fallback(source, filepath)
    return blocks


def _fallback(source: str, filepath: str) -> List[CodeBlock]:
    """Return the whole source as a single block."""
    return [
        CodeBlock(
            name=filepath,
            path=filepath,
            line_start=1,
            line_end=len(source.splitlines()) or 1,
            content=source,
            language="python",
        )
    ]
