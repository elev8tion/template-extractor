"""
Java content extractor using tree-sitter.

Extracts public classes and public methods from Java source.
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
        import tree_sitter_java  # type: ignore[import-untyped]
        from tree_sitter import Language, Parser  # type: ignore[import-untyped]
    except ImportError:
        logger.warning(
            "tree-sitter or tree-sitter-java not available; "
            "Java extraction will fall back to whole-file."
        )
        return None
    lang = Language(tree_sitter_java.language())
    parser = Parser(lang)
    _TS_PARSER = parser
    return _TS_PARSER


def _has_modifier(node, modifier_name: str) -> bool:
    """Check if a declaration node has a specific modifier (e.g., 'public')."""
    for child in node.children:
        if child.type == "modifiers":
            for mod in child.children:
                if mod.type == modifier_name:
                    return True
        elif child.type == modifier_name:
            return True
    return False


def _get_name(node) -> str | None:
    """Get the name from a declaration node."""
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return name_node.text.decode("utf-8")
    return None


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """Extract public classes and public methods from Java source."""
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
        if child.type == "class_declaration":
            if _has_modifier(child, "public"):
                name = _get_name(child)
                if name:
                    blocks.append(
                        CodeBlock(
                            name=name,
                            path=filepath,
                            line_start=child.start_point[0] + 1,
                            line_end=child.end_point[0] + 1,
                            content="\n".join(
                                lines[child.start_point[0] : child.end_point[0] + 1]
                            ),
                            language="java",
                        )
                    )
                # Also extract public methods within this class
                body_node = child.child_by_field_name("body")
                if body_node is not None:
                    for member in body_node.children:
                        if member.type == "method_declaration":
                            if _has_modifier(member, "public"):
                                mname = _get_name(member)
                                if mname:
                                    blocks.append(
                                        CodeBlock(
                                            name=f"{name}.{mname}",
                                            path=filepath,
                                            line_start=member.start_point[0] + 1,
                                            line_end=member.end_point[0] + 1,
                                            content="\n".join(
                                                lines[
                                                    member.start_point[0] : member.end_point[0] + 1
                                                ]
                                            ),
                                            language="java",
                                        )
                                    )
        elif child.type == "interface_declaration":
            if _has_modifier(child, "public"):
                name = _get_name(child)
                if name:
                    blocks.append(
                        CodeBlock(
                            name=name,
                            path=filepath,
                            line_start=child.start_point[0] + 1,
                            line_end=child.end_point[0] + 1,
                            content="\n".join(
                                lines[child.start_point[0] : child.end_point[0] + 1]
                            ),
                            language="java",
                        )
                    )

    if not blocks:
        return _fallback(source, filepath)
    return blocks


def _fallback(source: str, filepath: str) -> List[CodeBlock]:
    return [
        CodeBlock(
            name=filepath,
            path=filepath,
            line_start=1,
            line_end=len(source.splitlines()) or 1,
            content=source,
            language="java",
        )
    ]
