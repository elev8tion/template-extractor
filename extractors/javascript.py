"""
JavaScript content extractor using tree-sitter.

Extracts exported function and class declarations.
"""

from __future__ import annotations

import logging
from typing import List

from pi.skills.template_extractor.extractors import CodeBlock

logger = logging.getLogger(__name__)

_TS_PARSER = None


def _get_parser():
    global _TS_PARSER
    if _TS_PARSER is not None:
        return _TS_PARSER
    try:
        import tree_sitter_javascript  # type: ignore[import-untyped]
        from tree_sitter import Language, Parser  # type: ignore[import-untyped]
    except ImportError:
        logger.warning(
            "tree-sitter or tree-sitter-javascript not available; "
            "JavaScript extraction will fall back to whole-file."
        )
        return None
    lang = Language(tree_sitter_javascript.language())
    parser = Parser(lang)
    _TS_PARSER = parser
    return _TS_PARSER


def _is_top_level_export(node) -> bool:
    """Check if a node is an export statement at the top level."""
    # In tree-sitter-javascript, export_statement wraps the declaration.
    return node.type in (
        "export_statement",
        "lexical_declaration",
        "function_declaration",
        "class_declaration",
        "variable_declaration",
    )


def _is_exported(node) -> bool:
    """Check if a declaration is exported (either via 'export' or module.exports)."""
    if node.type == "export_statement":
        return True
    # Also handle `module.exports.x = ...` patterns – simplified.
    return False


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """Extract exported function/class/const declarations from JavaScript."""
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
        if child.type == "export_statement":
            # Extract the inner declaration node
            for inner in child.children:
                if inner.type in (
                    "function_declaration",
                    "class_declaration",
                    "lexical_declaration",
                    "variable_declaration",
                ):
                    _extract_decl(inner, lines, filepath, blocks)
        elif child.type in (
            "function_declaration",
            "class_declaration",
        ):
            _extract_decl(child, lines, filepath, blocks)
        elif child.type == "lexical_declaration":
            # Check if it's exported via `export const ...` at top level
            _extract_decl(child, lines, filepath, blocks)
        elif child.type == "expression_statement":
            # Handle module.exports patterns
            pass  # Too many variations; leave to whole-file fallback if needed

    if not blocks:
        return _fallback(source, filepath)
    return blocks


def _extract_decl(node, lines, filepath: str, blocks: List[CodeBlock]):
    """Extract a single declaration node into a CodeBlock."""
    name = _get_decl_name(node)
    if name is None:
        return
    line_start = node.start_point[0] + 1
    line_end = node.end_point[0] + 1
    content = "\n".join(lines[node.start_point[0] : node.end_point[0] + 1])
    blocks.append(
        CodeBlock(
            name=name,
            path=filepath,
            line_start=line_start,
            line_end=line_end,
            content=content,
            language="javascript",
        )
    )


def _get_decl_name(node) -> str | None:
    """Get the first name from a declaration node."""
    if node.type in ("function_declaration", "class_declaration"):
        name_node = node.child_by_field_name("name")
        return name_node.text.decode("utf-8") if name_node is not None else None
    if node.type in ("lexical_declaration", "variable_declaration"):
        for child in node.children:
            if child.type == "variable_declarator":
                name_node = child.child_by_field_name("name")
                return name_node.text.decode("utf-8") if name_node is not None else None
    return None


def _fallback(source: str, filepath: str) -> List[CodeBlock]:
    return [
        CodeBlock(
            name=filepath,
            path=filepath,
            line_start=1,
            line_end=len(source.splitlines()) or 1,
            content=source,
            language="javascript",
        )
    ]
