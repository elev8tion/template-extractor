"""
Robust file scanner that respects .gitignore (nested), skips symlinks,
detects binary files via python-magic (with fallback), and enforces
VALID_ROOT_DIRECTORIES.
"""

from __future__ import annotations

import logging
import os
import re
from collections import namedtuple
from typing import Callable, Dict, List, Optional, Sequence, Set

import pathspec  # type: ignore[import-untyped]

from pi.skills.template_extractor.config import (
    DEFAULT_TEXT_EXTENSIONS,
    IGNORE_DIRS,
    MAX_FILE_SIZE,
    VALID_ROOT_DIRECTORIES,
    ConfigurationError,
    SecurityError,
)

logger = logging.getLogger(__name__)

FileRecord = namedtuple("FileRecord", ["path", "size", "mime_type", "category"])

# ---------------------------------------------------------------------------
# Binary detection
# ---------------------------------------------------------------------------

# Common binary extensions used as fallback when python-magic / libmagic
# is unavailable.
_FALLBACK_BINARY_EXTENSIONS: Set[str] = {
    # Images
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".tif",
    ".svgz", ".heic", ".heif", ".raw",
    # Audio
    ".mp3", ".wav", ".ogg", ".flac", ".aac", ".m4a", ".wma",
    # Video
    ".mp4", ".avi", ".mov", ".mkv", ".webm", ".wmv", ".flv",
    # Archives
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tgz", ".tbz2",
    # Executables / libraries
    ".exe", ".dll", ".so", ".dylib", ".bin", ".app",
    # Documents (compound / binary)
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
    ".odt", ".ods", ".odp",
    # Fonts
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    # Database
    ".db", ".sqlite", ".sqlite3", ".mdb",
    # Compiled
    ".pyc", ".pyo", ".class", ".jar", ".war", ".ear",
    ".wasm", ".o", ".a", ".lib", ".obj",
    # Media / design
    ".psd", ".ai", ".sketch", ".blend", ".fbx", ".max",
    # Other binary
    ".iso", ".img", ".dmg", ".pkg", ".msi", ".deb", ".rpm",
    ".snappy", ".parquet", ".avro", ".npy", ".npz", ".pkl",
}


def _magic_available() -> bool:
    """Check whether python-magic (libmagic) can be imported."""
    try:
        import magic  # type: ignore[import-untyped]
        return True
    except ImportError:
        return False


def _detect_binary_by_magic(filepath: str) -> Optional[str]:
    """Return MIME type using python-magic, or None on failure."""
    try:
        import magic  # type: ignore[import-untyped]
        mime = magic.Magic(mime=True)
        return mime.from_file(filepath)
    except Exception:
        logger.debug("python-magic failed for %s", filepath, exc_info=True)
        return None


def _detect_binary_by_extension(filepath: str) -> Optional[str]:
    """Return pseudo-MIME or None if the extension is not in the fallback list."""
    ext = os.path.splitext(filepath)[1].lower()
    if ext in _FALLBACK_BINARY_EXTENSIONS:
        return f"application/x-fallback-{ext[1:]}"
    return None


def _detect_binary_by_content(filepath: str) -> Optional[str]:
    """
    Simple heuristic: read the first 512 bytes and look for null bytes.
    Common in many binary formats.  Returns 'application/octet-stream-detected'
    if a null byte is found.
    """
    try:
        with open(filepath, "rb") as fh:
            chunk = fh.read(512)
        if b"\x00" in chunk:
            return "application/octet-stream-detected"
    except OSError:
        pass
    return None


def _detect_binary(filepath: str) -> Optional[str]:
    """
    Best-effort binary detection.

    1. Try python-magic.
    2. If unavailable, try fallback extension list.
    3. Fall back to null-byte heuristic.
    4. Otherwise return None → treat as text.
    """
    if _magic_available():
        mime = _detect_binary_by_magic(filepath)
        if mime is not None:
            return mime
        # If magic returned something but it's text/*, we still fall through
        # to check. Actually, if magic returned a text mime, it's not binary.
        if mime is not None and mime.startswith("text/"):
            return None
        # For anything else from magic, trust it.
        return mime

    # Fallback path
    mime = _detect_binary_by_extension(filepath)
    if mime is not None:
        logger.warning(
            "Binary detection fallback used (python-magic unavailable). "
            "Treating '%s' as binary based on extension.",
            filepath,
        )
        return mime

    mime = _detect_binary_by_content(filepath)
    if mime is not None:
        logger.warning(
            "Binary detection fallback used (python-magic unavailable). "
            "Treating '%s' as binary based on null-byte heuristic.",
            filepath,
        )
        return mime

    return None


# ---------------------------------------------------------------------------
# .gitignore loading
# ---------------------------------------------------------------------------


def _collect_gitignore_specs(root: str) -> Dict[str, pathspec.PathSpec]:
    """
    Walk from *root* downward and collect a (dirpath -> PathSpec) mapping
    for every discovered .gitignore file.
    """
    specs: Dict[str, pathspec.PathSpec] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel = os.path.relpath(dirpath, root)
        if rel == ".":
            key = ""
        else:
            key = rel
        if ".gitignore" in filenames:
            path = os.path.join(dirpath, ".gitignore")
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    spec = pathspec.PathSpec.from_lines("gitwildmatch", fh)
                specs[key] = spec
            except Exception:
                logger.warning("Failed to parse .gitignore at %s", path, exc_info=True)
        # Prune IGNORE_DIRS to avoid descending into huge trees
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
    return specs


def _gitignore_matcher(
    specs: Dict[str, pathspec.PathSpec],
) -> Callable[[str, str], bool]:
    """
    Return a function that, given (rel_path, root), returns True if the path
    is ignored by any applicable .gitignore spec.
    """
    def matcher(rel_path: str, root: str) -> bool:
        parts = rel_path.replace("\\", "/").split("/")
        # Walk from most specific directory up to root
        for i in range(len(parts) - 1, -1, -1):
            prefix = "/".join(parts[:i]) if i > 0 else ""
            spec = specs.get(prefix)
            if spec is not None:
                if spec.match_file(rel_path):
                    return True
        # Also check root spec
        spec = specs.get("")
        if spec is not None and spec.match_file(rel_path):
            return True
        return False

    return matcher


# ---------------------------------------------------------------------------
# Path validation
# ---------------------------------------------------------------------------


def _resolve_safe_path(path: str) -> str:
    """Resolve to a real absolute path, following no symlinks in components."""
    return os.path.realpath(os.path.abspath(path))


def _is_within_valid_root(path: str) -> bool:
    """Return True if *path* lies inside one of the configured VALID_ROOT_DIRECTORIES."""
    resolved = _resolve_safe_path(path)
    for root_dir in VALID_ROOT_DIRECTORIES:
        resolved_root = _resolve_safe_path(root_dir)
        try:
            resolved_rel = os.path.relpath(resolved, resolved_root)
            if not resolved_rel.startswith("..") and not os.path.isabs(resolved_rel):
                return True
        except ValueError:
            # Different drives on Windows
            continue
    return False


def _validate_roots() -> None:
    """Raise ConfigurationError if VALID_ROOT_DIRECTORIES is empty."""
    if not VALID_ROOT_DIRECTORIES:
        raise ConfigurationError(
            "VALID_ROOT_DIRECTORIES is empty.  Set it to one or more allowed "
            "root directories before scanning."
        )


# ---------------------------------------------------------------------------
# Category classifier
# ---------------------------------------------------------------------------


def _classify(rel_path: str) -> str:
    """Classify a file into a template category based on extension."""
    ext = os.path.splitext(rel_path)[1].lower()
    basename = os.path.basename(rel_path).lower()

    mapping: Dict[str, str] = {
        ".py": "python",
        ".pyi": "python",
        ".pyx": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".go": "go",
        ".java": "java",
        ".json": "json",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".md": "markdown",
        ".rst": "text",
        ".txt": "text",
        ".sh": "shell",
        ".bash": "shell",
        ".zsh": "shell",
        ".toml": "toml",
        ".cfg": "config",
        ".conf": "config",
        ".ini": "config",
        ".properties": "config",
        ".html": "markup",
        ".css": "style",
        ".scss": "style",
        ".less": "style",
        ".sql": "sql",
        ".proto": "proto",
        ".tf": "terraform",
        ".hcl": "terraform",
    }

    if ext in mapping:
        return mapping[ext]

    if basename in ("dockerfile",):
        return "dockerfile"
    if basename.endswith(".dockerfile"):
        return "dockerfile"
    if basename in ("makefile",) or basename.endswith(".mk"):
        return "makefile"
    if basename.startswith(".env"):
        return "env"

    return "other"


# ---------------------------------------------------------------------------
# Main scan entry-point
# ---------------------------------------------------------------------------


def scan(root: str, *, follow_symlinks: bool = False) -> List[FileRecord]:
    """
    Scan *root* and return a list of FileRecord namedtuples for regular,
    text files only.

    Symlinks are skipped.
    .gitignore files (nested) are respected.
    Binary files are detected and excluded.
    VALID_ROOT_DIRECTORIES is enforced.
    IGNORE_DIRS are never traversed.
    """
    _validate_roots()

    abs_root = _resolve_safe_path(root)
    if not _is_within_valid_root(abs_root):
        raise SecurityError(
            f"Root path '{root}' (resolved: '{abs_root}') "
            f"is outside VALID_ROOT_DIRECTORIES: {VALID_ROOT_DIRECTORIES}"
        )

    if not os.path.isdir(abs_root):
        raise FileNotFoundError(f"Directory not found: {abs_root}")

    # Collect gitignore specs
    try:
        gitignore_specs = _collect_gitignore_specs(abs_root)
    except Exception as exc:
        logger.warning("Failed to collect .gitignore specs: %s", exc)
        gitignore_specs = {}

    is_ignored = _gitignore_matcher(gitignore_specs) if gitignore_specs else None

    results: List[FileRecord] = []

    for dirpath, dirnames, filenames in os.walk(abs_root, followlinks=follow_symlinks):
        # Prune IGNORE_DIRS
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]

        for fname in filenames:
            full = os.path.join(dirpath, fname)

            # 1. Skip symlinks
            if os.path.islink(full):
                logger.debug("Skipping symlink: %s", full)
                continue

            # 2. Must be a regular file
            if not os.path.isfile(full):
                continue

            # 3. Size check
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > MAX_FILE_SIZE:
                logger.debug("Skipping large file: %s (%d bytes)", full, size)
                continue

            # 4. Gitignore check
            try:
                rel = os.path.relpath(full, abs_root)
            except ValueError:
                continue
            if is_ignored is not None and is_ignored(rel, abs_root):
                logger.debug("Skipping gitignored file: %s", rel)
                continue

            # 5. Binary detection
            mime = _detect_binary(full)
            if mime is not None and not (
                mime.startswith("text/") or mime.startswith("application/json")
                or mime.startswith("application/xml")
                or mime.startswith("application/javascript")
            ):
                logger.debug("Skipping binary file: %s (%s)", rel, mime)
                continue

            # 6. Classify
            category = _classify(rel)

            results.append(
                FileRecord(
                    path=full,
                    size=size,
                    mime_type=mime or "text/plain",
                    category=category,
                )
            )

    logger.info("Scanner returned %d file(s) from %s", len(results), abs_root)
    return results
