"""
Content extraction package.

Each module exposes an ``extract(source: str, filepath: str) -> List[CodeBlock]``
function that uses Tree-sitter (where available) to extract top-level code blocks.
"""

from __future__ import annotations

from collections import namedtuple

CodeBlock = namedtuple(
    "CodeBlock", ["name", "path", "line_start", "line_end", "content", "language"]
)
