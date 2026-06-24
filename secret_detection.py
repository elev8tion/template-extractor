"""
Secret and project-identifier detection.

Integrates detect-secrets Python API (no subprocess) for primary detection,
with fallback to regex + Shannon entropy analysis.

Also provides ProjectIdentifierScanner to extract project identifiers from
metadata files (package.json, pyproject.toml, etc.).
"""

from __future__ import annotations

import json
import logging
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from pi.skills.template_extractor.config import (
    ENTROPY_MIN_LENGTH,
    ENTROPY_THRESHOLD,
    ENTROPY_WHITELIST_PATTERNS,
    PROJECT_METADATA_FILES,
    SANITIZE_RULES,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class SecretFinding:
    """A single secret detection result."""

    file_path: str
    line: int
    start_col: int
    end_col: int
    secret_type: str  # e.g. 'api_key', 'bearer_token', 'entropy'
    value: str  # The actual secret string found
    context: str  # The full line or snippet for context


# ---------------------------------------------------------------------------
# Shannon entropy
# ---------------------------------------------------------------------------


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy of string *s*."""
    if not s:
        return 0.0
    counter = Counter(s)
    length = len(s)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _compile_whitelist() -> List[re.Pattern]:
    """Compile whitelist patterns for entropy detection."""
    return [re.compile(p, re.IGNORECASE) for p in ENTROPY_WHITELIST_PATTERNS]


# ---------------------------------------------------------------------------
# Regex-based detection
# ---------------------------------------------------------------------------


def _compile_sanitize_rules() -> List[Tuple[str, re.Pattern]]:
    """Compile SANITIZE_RULES into a list of (name, compiled_regex)."""
    compiled: List[Tuple[str, re.Pattern]] = []
    for name, pattern, flags in SANITIZE_RULES:
        try:
            compiled.append((name, re.compile(pattern, flags)))
        except re.error as exc:
            logger.warning("Invalid regex in SANITIZE_RULES rule '%s': %s", name, exc)
    return compiled


# ---------------------------------------------------------------------------
# detect-secrets integration
# ---------------------------------------------------------------------------


def _detect_secrets_available() -> bool:
    """Check if detect-secrets can be imported."""
    try:
        import detect_secrets  # noqa: F401
        return True
    except ImportError:
        return False


def _run_detect_secrets(
    file_paths: List[str],
) -> Dict[str, List[SecretFinding]]:
    """
    Run detect-secrets scan_file on each file path using the library's Python API.

    Returns a mapping: file_path -> list of SecretFinding.
    """
    if not _detect_secrets_available():
        logger.warning(
            "detect-secrets library not available; falling back to regex+entropy only."
        )
        return {}

    try:
        from detect_secrets.core import scan as ds_scan
        from detect_secrets.settings import default_settings
    except ImportError:
        logger.warning("detect-secrets import failed; using regex+entropy fallback.")
        return {}

    results: Dict[str, List[SecretFinding]] = {}

    # Suppress detect-secrets stderr noise about plugin configuration
    import os as _os
    _stderr_fd = _os.dup(2)
    _null_fd = _os.open(_os.devnull, _os.O_WRONLY)
    _os.dup2(_null_fd, 2)
    try:
        for fp in file_paths:
            try:
                # detect_secrets.scan.scan_file returns a list of PotentialSecret
                findings = list(ds_scan.scan_file(fp))
                converted = []
                for secret in findings:
                    converted.append(
                        SecretFinding(
                            file_path=fp,
                            line=getattr(secret, "line_number", 0),
                            start_col=0,
                            end_col=0,
                            secret_type=getattr(secret, "type", "unknown"),
                            value=getattr(secret, "secret_value", ""),
                            context=getattr(secret, "context", ""),
                        )
                    )
                if converted:
                    results[fp] = converted
            except Exception:
                logger.debug("detect-secrets failed for %s", fp, exc_info=True)
    finally:
        _os.dup2(_stderr_fd, 2)
        _os.close(_stderr_fd)
        _os.close(_null_fd)

    return results


# ---------------------------------------------------------------------------
# Entropy detection
# ---------------------------------------------------------------------------


def _find_entropy_candidates(
    file_path: str,
    content: str,
    whitelist: List[re.Pattern],
) -> List[SecretFinding]:
    """
    Find high-entropy strings in *content* that aren't on the whitelist.

    Scans the content line by line, extracting contiguous alphanumeric+symbol
    tokens that are at least ENTROPY_MIN_LENGTH characters long.
    """
    findings: List[SecretFinding] = []
    candidate_re = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")

    for line_no, line in enumerate(content.splitlines(), start=1):
        for match in candidate_re.finditer(line):
            token = match.group(0)
            if any(wl.match(token) for wl in whitelist):
                continue
            entropy = _shannon_entropy(token)
            if entropy > ENTROPY_THRESHOLD and len(token) >= ENTROPY_MIN_LENGTH:
                findings.append(
                    SecretFinding(
                        file_path=file_path,
                        line=line_no,
                        start_col=match.start(),
                        end_col=match.end(),
                        secret_type="entropy",
                        value=token,
                        context=line.strip(),
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Custom regex detection
# ---------------------------------------------------------------------------


def _find_custom_regex(
    file_path: str,
    content: str,
    rules: List[Tuple[str, re.Pattern]],
) -> List[SecretFinding]:
    """Run custom regex rules against file content."""
    findings: List[SecretFinding] = []

    for rule_name, pattern in rules:
        for match in pattern.finditer(content):
            line_no = content[: match.start()].count("\n") + 1
            line_start = content.rfind("\n", 0, match.start()) + 1
            line_end = content.find("\n", match.end())
            if line_end == -1:
                line_end = len(content)
            context_line = content[line_start:line_end].strip()

            # Prefer group 1 (the actual secret) if it exists, else group 0
            try:
                value = match.group(1)
            except IndexError:
                value = match.group(0)

            findings.append(
                SecretFinding(
                    file_path=file_path,
                    line=line_no,
                    start_col=match.start() - line_start,
                    end_col=match.end() - line_start,
                    secret_type=rule_name,
                    value=value,
                    context=context_line,
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Unified detection
# ---------------------------------------------------------------------------


def detect_secrets_in_files(
    file_paths: List[str],
    *,
    use_detect_secrets: bool = True,
) -> Dict[str, List[SecretFinding]]:
    """
    Run all detection layers against the given files.

    Returns a dict mapping file_path -> list of SecretFinding.

    Layers:
    1. detect-secrets Python API (if available and *use_detect_secrets*)
    2. Custom regex rules from SANITIZE_RULES
    3. Entropy analysis with whitelist filtering
    """
    all_findings: Dict[str, List[SecretFinding]] = {}

    # Layer 1: detect-secrets
    if use_detect_secrets and _detect_secrets_available():
        ds_results = _run_detect_secrets(file_paths)
        for fp, findings in ds_results.items():
            all_findings.setdefault(fp, []).extend(findings)

    # Compile rules once
    rules = _compile_sanitize_rules()
    whitelist = _compile_whitelist()

    # Layers 2 & 3: custom regex + entropy on each file
    for fp in file_paths:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except Exception:
            logger.debug("Could not read %s for secret detection", fp, exc_info=True)
            continue

        # Custom regex
        regex_findings = _find_custom_regex(fp, content, rules)
        if regex_findings:
            all_findings.setdefault(fp, []).extend(regex_findings)

        # Entropy
        entropy_findings = _find_entropy_candidates(fp, content, whitelist)
        if entropy_findings:
            all_findings.setdefault(fp, []).extend(entropy_findings)

    return all_findings


# ---------------------------------------------------------------------------
# ProjectIdentifierScanner
# ---------------------------------------------------------------------------


@dataclass
class ProjectIdentifier:
    """Project identity extracted from metadata."""

    name: str = ""
    version: str = ""
    prefixes: List[str] = field(default_factory=list)
    root_directory_name: str = ""


class ProjectIdentifierScanner:
    """
    Scans known project metadata files to extract project name, version,
    and common prefixes.

    The user can override any extracted value via configuration.
    """

    def __init__(
        self,
        root_dir: str,
        overrides: Optional[Dict[str, Any]] = None,
    ):
        self.root_dir = root_dir
        self.overrides = overrides or {}

    def scan(self) -> ProjectIdentifier:
        """Extract project identifiers from metadata files in the root directory."""
        import os

        ident = ProjectIdentifier()

        # Extract root directory name
        ident.root_directory_name = os.path.basename(os.path.abspath(self.root_dir))

        # Check for common metadata files
        for meta_file in PROJECT_METADATA_FILES:
            path = os.path.join(self.root_dir, meta_file)
            if not os.path.isfile(path):
                continue

            try:
                if meta_file == "package.json":
                    ident = self._from_package_json(path, ident)
                elif meta_file == "pyproject.toml":
                    ident = self._from_pyproject_toml(path, ident)
                elif meta_file == "go.mod":
                    ident = self._from_go_mod(path, ident)
                elif meta_file == "Cargo.toml":
                    ident = self._from_cargo_toml(path, ident)
            except Exception:
                logger.debug("Failed to parse %s", path, exc_info=True)

        # Apply overrides
        if "name" in self.overrides:
            ident.name = self.overrides["name"]
        if "version" in self.overrides:
            ident.version = self.overrides["version"]
        if "prefixes" in self.overrides:
            ident.prefixes = self.overrides["prefixes"]
        if "root_directory_name" in self.overrides:
            ident.root_directory_name = self.overrides["root_directory_name"]

        # Build default prefixes from name
        if ident.name and not ident.prefixes:
            ident.prefixes = self._derive_prefixes(ident.name)

        if ident.root_directory_name and ident.root_directory_name not in ident.prefixes:
            ident.prefixes.append(ident.root_directory_name)

        return ident

    # -------------------------------------------------------------------
    # Metadata parsers
    # -------------------------------------------------------------------

    def _from_package_json(self, path: str, ident: ProjectIdentifier) -> ProjectIdentifier:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            ident.name = data.get("name", ident.name)
            ident.version = data.get("version", ident.version)
        return ident

    def _from_pyproject_toml(self, path: str, ident: ProjectIdentifier) -> ProjectIdentifier:
        try:
            import toml  # type: ignore[import-untyped]
        except ImportError:
            return ident
        with open(path, "r", encoding="utf-8") as fh:
            data = toml.load(fh)
        project = data.get("project", data.get("tool", {}).get("poetry", {}))
        if isinstance(project, dict):
            ident.name = project.get("name", ident.name)
            ident.version = project.get("version", ident.version)
        return ident

    def _from_go_mod(self, path: str, ident: ProjectIdentifier) -> ProjectIdentifier:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("module "):
                    ident.name = line.split("module ", 1)[1].strip()
                    break
        return ident

    def _from_cargo_toml(self, path: str, ident: ProjectIdentifier) -> ProjectIdentifier:
        try:
            import toml  # type: ignore[import-untyped]
        except ImportError:
            return ident
        with open(path, "r", encoding="utf-8") as fh:
            data = toml.load(fh)
        package = data.get("package", {})
        if isinstance(package, dict):
            ident.name = package.get("name", ident.name)
            ident.version = package.get("version", ident.version)
        return ident

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    @staticmethod
    def _derive_prefixes(name: str) -> List[str]:
        """Derive likely identifier prefixes from a project name."""
        prefixes: List[str] = []
        if not name:
            return prefixes

        # npm scoped package (@scope/name)
        if "/" in name:
            parts = name.split("/")
            prefixes.append(name)  # full scoped name
            if len(parts) > 1:
                prefixes.append(parts[-1])  # just the package part

        prefixes.append(name)

        # kebab-to-snake variants
        prefixes.append(name.replace("-", "_"))
        prefixes.append(name.replace("-", ""))

        return list(dict.fromkeys(prefixes))  # deduplicate, preserve order
