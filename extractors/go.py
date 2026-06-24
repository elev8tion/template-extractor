"""
Go content extractor using tree-sitter.

Extracts exported function and type declarations from Go source.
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
        import tree_sitter_go  # type: ignore[import-untyped]
        from tree_sitter import Language, Parser  # type: ignore[import-untyped]
    except ImportError:
        logger.warning(
            "tree-sitter or tree-sitter-go not available; "
            "Go extraction will fall back to whole-file."
        )
        return None
    lang = Language(tree_sitter_go.language())
    parser = Parser(lang)
    _TS_PARSER = parser
    return _TS_PARSER


def _is_exported(name: str) -> bool:
    """In Go, an identifier is exported if it starts with an uppercase letter."""
    return len(name) > 0 and name[0].isupper()


def extract(source: str, filepath: str) -> List[CodeBlock]:
    """Extract exported function and type declarations from Go."""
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
        if child.type == "function_declaration":
            name_node = child.child_by_field_name("name")
            if name_node is not None:
                name = name_node.text.decode("utf-8")
                if _is_exported(name):
                    blocks.append(
                        CodeBlock(
                            name=name,
                            path=filepath,
                            line_start=child.start_point[0] + 1,
                            line_end=child.end_point[0] + 1,
                            content="\n".join(
                                lines[child.start_point[0] : child.end_point[0] + 1]
                            ),
                            language="go",
                        )
                    )
        elif child.type == "type_declaration":
            # type_declaration may contain multiple type_spec children
            for type_child in child.children:
                if type_child.type == "type_spec":
                    name_node = type_child.child_by_field_name("name")
                    if name_node is not None:
                        name = name_node.text.decode("utf-8")
                        if _is_exported(name):
                            blocks.append(
                                CodeBlock(
                                    name=name,
                                    path=filepath,
                                    line_start=type_child.start_point[0] + 1,
                                    line_end=type_child.end_point[0] + 1,
                                    content="\n".join(
                                        lines[
                                            type_child.start_point[0] : type_child.end_point[0] + 1
                                        ]
                                    ),
                                    language="go",
                                )
                            )
        elif child.type == "method_declaration":
            # Methods are inside other blocks in tree-sitter-go; may not appear top-level.
            # Skip them.
            pass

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
            language="go",
        )
    ]
