"""
TypeScript content extractor using tree-sitter.

Extracts exported type, interface, function, class, const declarations.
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
        import tree_sitter_typescript  # type: ignore[import-untyped]
        from tree_sitter import Language, Parser  # type: ignore[import-untyped]
    except ImportError:
        logger.warning(
            "tree-sitter or tree-sitter-typescript not available; "
            "TypeScript extraction will fall back to whole-file."
        )
        return None
    # Use the TypeScript (not TSX) grammar for .ts files
    # tree-sitter-typescript provides both typescript and tsx.
    lang = Language(tree_sitter_typescript.language_typescript())
    parser = Parser(lang)
    _TS_PARSER = parser
    return _TS_PARSER


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """Extract exported declarations from TypeScript source."""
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
            for inner in child.children:
                if inner.type in _DECL_TYPES:
                    _extract_decl(inner, lines, filepath, blocks, child)
        elif child.type in _DECL_TYPES:
            _extract_decl(child, lines, filepath, blocks)
        elif child.type == "expression_statement":
            # Handle `export default ...` which might be an expression_statement
            # containing an export keyword
            pass

    if not blocks:
        return _fallback(source, filepath)
    return blocks


_DECL_TYPES = {
    "function_declaration",
    "class_declaration",
    "lexical_declaration",
    "variable_declaration",
    "interface_declaration",
    "type_alias_declaration",
    "enum_declaration",
    "abstract_class_declaration",
}


def _extract_decl(
    node,
    lines,
    filepath: str,
    blocks: List[CodeBlock],
    export_node=None,
):
    """Extract a declaration into a CodeBlock."""
    name = _get_decl_name(node)
    if name is None:
        return
    use_node = export_node if export_node is not None else node
    line_start = use_node.start_point[0] + 1
    line_end = use_node.end_point[0] + 1
    content = "\n".join(lines[use_node.start_point[0] : use_node.end_point[0] + 1])
    blocks.append(
        CodeBlock(
            name=name,
            path=filepath,
            line_start=line_start,
            line_end=line_end,
            content=content,
            language="typescript",
        )
    )


def _get_decl_name(node) -> str | None:
    """Extract the name from a declaration node."""
    if node.type in (
        "function_declaration",
        "class_declaration",
        "interface_declaration",
        "type_alias_declaration",
        "enum_declaration",
        "abstract_class_declaration",
    ):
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
            language="typescript",
        )
    ]
