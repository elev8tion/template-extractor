"""
Central orchestrator for the template-extractor skill.

Workflow:
1. Validate configuration (VALID_ROOT_DIRECTORIES must be non-empty).
2. Scan the source directory (respecting .gitignore, skipping symlinks, etc.).
3. Run secret detection exclusively on files returned by the scanner.
4. Extract project identifiers from metadata.
5. For each candidate file, extract code blocks (via language extractors).
6. Sanitize extracted blocks (secret placeholders, identifier substitutions).
7. If interactive review is enabled, present summary and allow user actions.
8. Output templates in the requested format to a validated output directory.
"""

from __future__ import annotations

import importlib
import logging
import os
import sys
from typing import Any, Callable, Dict, List, Optional, Set

from pi.skills.template_extractor.config import (
    CONTENT_EXTRACTORS,
    DEFAULT_OUTPUT_DIR,
    MAX_TEMPLATE_CONTENT_LENGTH,
    VALID_ROOT_DIRECTORIES,
    ConfigurationError,
    SecurityError,
    validate_config,
)
from pi.skills.template_extractor.extractors import CodeBlock
from pi.skills.template_extractor.formatters import (
    format_as_json,
    format_as_text,
    format_as_yaml,
    format_diff,
    format_summary,
)
from pi.skills.template_extractor.sanitizer import SanitizedContent, sanitize
from pi.skills.template_extractor.scanner import FileRecord, scan
from pi.skills.template_extractor.secret_detection import (
    ProjectIdentifier,
    ProjectIdentifierScanner,
    SecretFinding,
    detect_secrets_in_files,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Extractor loader
# ---------------------------------------------------------------------------


def _load_extractor(ext: str):
    """Dynamically load an extractor module by extension."""
    module_path = CONTENT_EXTRACTORS.get(ext)
    if module_path is None:
        return None
    try:
        return importlib.import_module(module_path)
    except ImportError:
        logger.debug("Cannot import extractor for %s (%s)", ext, module_path)
        return None


# ---------------------------------------------------------------------------
# Output validation
# ---------------------------------------------------------------------------


def _validate_output_dir(output_dir: str, cwd: str) -> str:
    """
    Validate that *output_dir* lies within a safe root (default: $CWD/output).

    Returns the resolved absolute path.
    Raises ValueError if the path escapes the safe root.
    """
    safe_root = os.path.realpath(os.path.join(cwd, "output"))
    resolved = os.path.realpath(os.path.abspath(output_dir or safe_root))

    try:
        rel = os.path.relpath(resolved, safe_root)
    except ValueError:
        raise ValueError(
            f"Output directory '{output_dir}' resolves to a path on a different "
            f"filesystem than safe root '{safe_root}'."
        )

    if rel.startswith("..") or os.path.isabs(rel):
        raise ValueError(
            f"Output directory '{output_dir}' (resolved: '{resolved}') escapes "
            f"the safe output root '{safe_root}'."
        )

    os.makedirs(resolved, exist_ok=True)
    return resolved


# ---------------------------------------------------------------------------
# Duplicate detection
# ---------------------------------------------------------------------------


def _content_hash(content: str) -> str:
    """Return a hash for content deduplication."""
    import hashlib
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------


def run(
    source_dir: str,
    *,
    output_format: str = "json",
    review: bool = True,
    dry_run: bool = False,
    output_dir: str | None = None,
    accept_all: bool = False,
    interactive_callback: Callable[..., Any] | None = None,
) -> List[Dict[str, Any]]:
    """
    Run the full template-extractor workflow.

    Parameters
    ----------
    source_dir : str
        Root directory to scan.
    output_format : str
        'json', 'yaml', or 'text'.
    review : bool
        If True, present an interactive summary and allow user actions.
    dry_run : bool
        If True, print diffs but do not save files.
    output_dir : str or None
        Where to write output files. Defaults to $CWD/output.
    accept_all : bool
        If True, skip interactive review and accept all templates.
    interactive_callback : callable or None
        For programmatic use: called with (templates, summary_text).
        Should return a list of accepted template indices or None to accept all.

    Returns
    -------
    List of template dicts (name, description, original_path, sanitized_content,
    placeholders_used).
    """
    # 1. Validate configuration
    try:
        validate_config()
    except ConfigurationError:
        logger.error(
            "VALID_ROOT_DIRECTORIES is empty.  Set it to one or more allowed "
            "root directories before invoking the template-extractor."
        )
        raise

    cwd = os.getcwd()

    # 2. Scan
    logger.info("Scanning source directory: %s", source_dir)
    try:
        file_records: List[FileRecord] = scan(source_dir)
    except (ConfigurationError, SecurityError, FileNotFoundError):
        logger.exception("Scanner failed.")
        raise

    if not file_records:
        logger.warning("No files found in %s", source_dir)
        return []

    file_paths = [fr.path for fr in file_records]
    logger.info("Scanner returned %d files.", len(file_paths))

    # 3. Secret detection (only on scanner results)
    logger.info("Running secret detection on %d files...", len(file_paths))
    secrets_map: Dict[str, List[SecretFinding]] = detect_secrets_in_files(file_paths)

    files_with_secrets = sum(1 for v in secrets_map.values() if v)
    total_findings = sum(len(v) for v in secrets_map.values())
    logger.info(
        "Secret detection complete: %d findings in %d files.",
        total_findings,
        files_with_secrets,
    )

    # 4. Project identifier extraction
    scanner = ProjectIdentifierScanner(source_dir)
    project_id: ProjectIdentifier = scanner.scan()
    logger.info("Project identifier: name=%r, prefixes=%r", project_id.name, project_id.prefixes)

    # 5. Extract templates
    templates: List[Dict[str, Any]] = []
    seen_hashes: Set[str] = set()
    duplicates_skipped = 0

    for fr in file_records:
        ext = os.path.splitext(fr.path)[1].lower()
        extractor_mod = _load_extractor(ext)

        try:
            with open(fr.path, "r", encoding="utf-8", errors="replace") as fh:
                raw_source = fh.read()
        except Exception:
            logger.debug("Cannot read %s, skipping.", fr.path)
            continue

        # Extract code blocks
        if extractor_mod is not None and hasattr(extractor_mod, "extract"):
            try:
                blocks: List[CodeBlock] = extractor_mod.extract(raw_source, fr.path)
            except Exception:
                logger.warning("Extractor failed for %s; using whole-file fallback.", fr.path)
                blocks = _whole_file_block(raw_source, fr)
        else:
            blocks = _whole_file_block(raw_source, fr)

        for block in blocks:
            # Sanitize
            sanitized: SanitizedContent = sanitize(
                block.content,
                secrets_map,
                identifier_map=project_id,
                filepath=fr.path,
            )

            # Truncate if too long
            content = sanitized.content
            if len(content) > MAX_TEMPLATE_CONTENT_LENGTH:
                logger.warning("Truncating template %s (exceeds max length).", block.name)
                content = content[:MAX_TEMPLATE_CONTENT_LENGTH] + "\n... [TRUNCATED]"

            # Deduplicate
            h = _content_hash(content)
            if h in seen_hashes:
                duplicates_skipped += 1
                logger.debug("Skipping duplicate template: %s", block.name)
                continue
            seen_hashes.add(h)

            # Build description
            description = (
                f"Extracted {block.language} block '{block.name}' "
                f"from {os.path.relpath(fr.path, source_dir)} "
                f"(L{block.line_start}-L{block.line_end})"
            )

            templates.append(
                {
                    "name": block.name,
                    "description": description,
                    "original_path": fr.path,
                    "language": block.language,
                    "line_start": block.line_start,
                    "line_end": block.line_end,
                    "sanitized_content": content,
                    "placeholders_used": sanitized.placeholders_used,
                    "changes": [vars(c) for c in sanitized.changes],
                    "has_secrets": len(sanitized.placeholders_used) > 0,
                }
            )

    if duplicates_skipped:
        logger.info("Deduplication: %d duplicate templates skipped.", duplicates_skipped)

    # 6. Interactive review / batch accept
    templates = _interactive_review(
        templates,
        review=review,
        accept_all=accept_all,
        dry_run=dry_run,
        interactive_callback=interactive_callback,
    )

    # 7. Validate & write output
    out_dir = _validate_output_dir(output_dir, cwd)
    if not dry_run and templates:
        _write_output(templates, out_dir, output_format)

    return templates


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _whole_file_block(source: str, fr: FileRecord) -> List[CodeBlock]:
    """Create a single whole-file CodeBlock."""
    return [
        CodeBlock(
            name=os.path.basename(fr.path),
            path=fr.path,
            line_start=1,
            line_end=len(source.splitlines()) or 1,
            content=source,
            language=fr.category,
        )
    ]


def _interactive_review(
    templates: List[Dict[str, Any]],
    *,
    review: bool,
    accept_all: bool,
    dry_run: bool,
    interactive_callback: Callable[..., Any] | None,
) -> List[Dict[str, Any]]:
    """
    Present interactive review if enabled.

    Returns the final list of accepted templates.
    """
    if not templates:
        return templates

    # Compute summary
    with_secrets = [t for t in templates if t["has_secrets"]]
    without_secrets = [t for t in templates if not t["has_secrets"]]
    total_placeholders = sum(len(t["placeholders_used"]) for t in templates)
    total_changes = sum(len(t["changes"]) for t in templates)

    summary = format_summary(
        len(templates),
        len(with_secrets),
        len(without_secrets),
        total_placeholders,
        total_changes,
    )

    if not review and not interactive_callback:
        logger.info("Review disabled; accepting all templates.")
        return templates

    if accept_all:
        logger.info("Batch accept: accepting all templates.")
        return templates

    if interactive_callback is not None:
        # Programmatic review
        print(summary)
        accepted = interactive_callback(templates, summary)
        if accepted is None:
            return templates  # accept all
        if isinstance(accepted, list):
            indices = set(accepted)
            return [t for i, t in enumerate(templates) if i in indices]
        return templates

    if dry_run:
        logger.info("DRY RUN – printing diffs (not saving):\n")
        for tmpl in templates:
            for change in tmpl.get("changes", []):
                logger.info(
                    "  %s L%d: %s -> %s",
                    tmpl["name"],
                    change.get("line", 0),
                    change.get("old_text", ""),
                    change.get("new_text", ""),
                )
        logger.info("Dry run complete. No files written.")
        return templates

    # ---- Built-in interactive CLI review ----
    print(summary)
    print()

    # Offer batch accept of zero-secret templates
    if without_secrets:
        response = _prompt(
            f"Accept all {len(without_secrets)} template(s) with ZERO detected secrets? [Y/n]: "
        )
        if response.lower() in ("", "y", "yes"):
            logger.info("Batch-accepted %d zero-secret templates.", len(without_secrets))
            # They stay in the list; we only prompt about the ones with secrets
        else:
            # User wants individual review even for zero-secret ones
            pass

    # Individual review for templates with secrets
    accepted_templates = []
    for i, tmpl in enumerate(templates):
        if not tmpl["has_secrets"]:
            accepted_templates.append(tmpl)
            continue

        print(f"\n--- Template {i+1}/{len(templates)} ---")
        print(f"  Name:        {tmpl['name']}")
        print(f"  Language:    {tmpl['language']}")
        print(f"  Original:    {tmpl['original_path']}")
        print(f"  Placeholders: {len(tmpl['placeholders_used'])}")
        for ph, orig in tmpl["placeholders_used"].items():
            print(f"    {ph}: {orig[:60]}...")
        print(f"  Content preview:")
        for line in tmpl["sanitized_content"].splitlines()[:10]:
            print(f"    {line}")
        if tmpl["sanitized_content"].count("\n") > 10:
            print("    ...")

        action = _prompt("  [A]ccept / [R]eject / [V]iew diff? ").lower()
        if action in ("a", "accept"):
            accepted_templates.append(tmpl)
        elif action in ("v", "view"):
            # Show a diff (approximate - we show changes)
            for change in tmpl.get("changes", []):
                print(
                    f"    L{change.get('line', 0)}: "
                    f"{change.get('old_text', '')} -> {change.get('new_text', '')}"
                )
            action2 = _prompt("  [A]ccept / [R]eject? ").lower()
            if action2 in ("a", "accept"):
                accepted_templates.append(tmpl)
            else:
                logger.info("Rejected template: %s", tmpl["name"])
        else:
            logger.info("Rejected template: %s", tmpl["name"])

    return accepted_templates


def _prompt(text: str) -> str:
    """Prompt the user for input."""
    try:
        return input(text).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def _write_output(
    templates: List[Dict[str, Any]],
    output_dir: str,
    output_format: str,
) -> None:
    """Write templates to the output directory."""
    import time

    ts = time.strftime("%Y%m%dT%H%M%S")

    if output_format == "json":
        ext = "json"
        formatter = format_as_json
    elif output_format == "yaml":
        ext = "yaml"
        formatter = format_as_yaml
    else:
        ext = "txt"
        formatter = format_as_text

    # Write template catalog
    catalog_path = os.path.join(output_dir, f"templates-{ts}.{ext}")
    with open(catalog_path, "w", encoding="utf-8") as fh:
        fh.write(formatter(templates))
    logger.info("Template catalog written to %s", catalog_path)

    # Write individual template files
    individuals_dir = os.path.join(output_dir, f"individual-{ts}")
    os.makedirs(individuals_dir, exist_ok=True)
    for i, tmpl in enumerate(templates, start=1):
        ext_map = {
            "python": ".py",
            "javascript": ".js",
            "typescript": ".ts",
            "go": ".go",
            "java": ".java",
            "json": ".json",
            "yaml": ".yaml",
        }
        file_ext = ext_map.get(tmpl.get("language", ""), ".txt")
        fname = f"{i:04d}_{_safe_filename(tmpl['name'])}{file_ext}"
        fpath = os.path.join(individuals_dir, fname)
        with open(fpath, "w", encoding="utf-8") as fh:
            fh.write(tmpl["sanitized_content"])

    logger.info("%d individual templates written to %s", len(templates), individuals_dir)


def _safe_filename(name: str) -> str:
    """Make a safe filename from a template name."""
    import re
    name = re.sub(r"[^\w\-_\.]", "_", name)
    return name[:80]


# ---------------------------------------------------------------------------
# Convenience entry points
# ---------------------------------------------------------------------------


def run_cli() -> None:
    """CLI entry point (pi-template-extractor)."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Extract reusable templates from a codebase with secret detection and sanitization."
    )
    parser.add_argument(
        "--source",
        required=True,
        help="Root directory of the codebase to scan.",
    )
    parser.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="json",
        help="Output in JSON format (default).",
    )
    parser.add_argument(
        "--yaml",
        dest="output_format",
        action="store_const",
        const="yaml",
        help="Output in YAML format.",
    )
    parser.add_argument(
        "--text",
        dest="output_format",
        action="store_const",
        const="text",
        help="Output in human-readable text format.",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Directory for output files (default: $CWD/output).",
    )
    parser.add_argument(
        "--no-review",
        action="store_true",
        help="Skip interactive review and accept all templates.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print diffs but do not write output files.",
    )
    parser.add_argument(
        "--accept-all",
        action="store_true",
        help="Accept all templates without prompting.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose (DEBUG) logging.",
    )
    parser.add_argument(
        "--valid-roots",
        nargs="*",
        default=None,
        help="Set VALID_ROOT_DIRECTORIES (overrides config default).",
    )

    args = parser.parse_args()

    # Setup logging
    level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    # Override VALID_ROOT_DIRECTORIES if provided
    if args.valid_roots is not None:
        from pi.skills.template_extractor.config import VALID_ROOT_DIRECTORIES
        VALID_ROOT_DIRECTORIES.clear()
        VALID_ROOT_DIRECTORIES.extend(args.valid_roots)

    try:
        result = run(
            source_dir=args.source,
            output_format=args.output_format,
            review=not args.no_review,
            dry_run=args.dry_run,
            output_dir=args.output_dir,
            accept_all=args.accept_all,
        )
        if result:
            print(format_summary(
                len(result),
                sum(1 for t in result if t["has_secrets"]),
                sum(1 for t in result if not t["has_secrets"]),
                sum(len(t["placeholders_used"]) for t in result),
                sum(len(t["changes"]) for t in result),
            ))
    except Exception as exc:
        logger.error("Template extraction failed: %s", exc)
        sys.exit(1)
