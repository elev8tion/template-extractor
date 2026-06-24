"""
Central configuration for the template-extractor skill.

All tunable parameters, dependency hints, extraction rules, sanitization
patterns, and mandatory safety constraints live here.

IGNORE_DIRS  - directories never traversed during scanning.
VALID_ROOT_DIRECTORIES - empty by default; the skill *refuses* to run unless
                         explicitly set to a non-empty list.
FILE_PATTERNS - mapping from template category -> list of glob patterns.
CONTENT_EXTRACTORS - mapping of file extension -> extractor module dot-path.
SANITIZE_RULES - regex + entropy patterns for secret / sensitive data detection.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Tuple

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ConfigurationError(Exception):
    """Raised when the skill configuration is missing mandatory settings."""


class SecurityError(Exception):
    """Raised when a security boundary would be violated (e.g. path traversal)."""


# ---------------------------------------------------------------------------
# Safe defaults
# ---------------------------------------------------------------------------

IGNORE_DIRS: List[str] = [
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".idea",
    ".vscode",
    ".DS_Store",
    "dist",
    "build",
]

# Must be explicitly configured before the skill will scan anything.
VALID_ROOT_DIRECTORIES: List[str] = []

# ---------------------------------------------------------------------------
# File categorisation
# ---------------------------------------------------------------------------

FILE_PATTERNS: Dict[str, List[str]] = {
    "python": ["*.py", "*.pyi", "*.pyx"],
    "javascript": ["*.js", "*.mjs", "*.cjs"],
    "typescript": ["*.ts", "*.tsx"],
    "go": ["*.go"],
    "java": ["*.java"],
    "json": ["*.json"],
    "yaml": ["*.yaml", "*.yml"],
    "markdown": ["*.md", "*.mdx"],
    "toml": ["*.toml"],
    "shell": ["*.sh", "*.bash", "*.zsh"],
    "dockerfile": ["Dockerfile", "*.dockerfile"],
    "env": [".env", "*.env"],
    "config": ["*.cfg", "*.conf", "*.ini", "*.properties"],
    "makefile": ["Makefile", "*.mk"],
    "text": ["*.txt", "*.rst"],
}

# ---------------------------------------------------------------------------
# Content extractors (file extension -> dotted module path)
# ---------------------------------------------------------------------------

CONTENT_EXTRACTORS: Dict[str, str] = {
    ".py": "pi.skills.template_extractor.extractors.python",
    ".pyi": "pi.skills.template_extractor.extractors.python",
    ".js": "pi.skills.template_extractor.extractors.javascript",
    ".mjs": "pi.skills.template_extractor.extractors.javascript",
    ".cjs": "pi.skills.template_extractor.extractors.javascript",
    ".ts": "pi.skills.template_extractor.extractors.typescript",
    ".tsx": "pi.skills.template_extractor.extractors.typescript",
    ".go": "pi.skills.template_extractor.extractors.go",
    ".java": "pi.skills.template_extractor.extractors.java",
    ".json": "pi.skills.template_extractor.extractors.json",
    ".yaml": "pi.skills.template_extractor.extractors.yaml",
    ".yml": "pi.skills.template_extractor.extractors.yaml",
}

# ---------------------------------------------------------------------------
# Sanitize rules
# ---------------------------------------------------------------------------

# Each rule is a (name, regex_pattern, flags) tuple.
# Flags is a bitmask of re.IGNORECASE, re.MULTILINE, etc.
SANITIZE_RULES: List[Tuple[str, str, int]] = [
    # API keys / tokens (generic)
    (
        "api_key",
        r"(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-.]{16,})['\"]?",
        re.IGNORECASE,
    ),
    # Bearer/JWT tokens
    (
        "bearer_token",
        r"Authorization\s*:\s*Bearer\s+([A-Za-z0-9\-._~+/]+=*)",
        0,
    ),
    # Connection strings
    (
        "connection_string",
        r"(?:mongodb|postgres(?:ql)?|mysql|redis|sqlite|jdbc|https?)://[^\s\"']+",
        re.IGNORECASE,
    ),
    # Environment variable assignments (potentially sensitive)
    (
        "env_secret",
        r'(?:export\s+)?([A-Z_][A-Z0-9_]*\s*(?:SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL|PRIVATE|AUTH)\s*[A-Z_]*)'
        r'\s*[:=]\s*([^\s"\']{8,})',
        0,
    ),
    # password=... patterns in config/scripts
    (
        "password_equal",
        r"(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s\"']{6,})['\"]?",
        re.IGNORECASE,
    ),
    # Private key headers (multi-line PEM)
    (
        "pem_private",
        r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+)?PRIVATE\s+KEY-----",
        0,
    ),
    # AWS access keys
    (
        "aws_key",
        r"AKIA[0-9A-Z]{16}",
        0,
    ),
    # GitHub tokens
    (
        "github_token",
        r"(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})",
        0,
    ),
    # Generic secret in comments
    (
        "comment_secret",
        r"#.*?(?:secret|token|password|key|credential)\s*[:=]\s*\S+",
        0,
    ),
]

# Entropy detection threshold
ENTROPY_THRESHOLD: float = 4.0
ENTROPY_MIN_LENGTH: int = 16

# Token / hex whitelist patterns (excluded from entropy flagging)
ENTROPY_WHITELIST_PATTERNS: List[str] = [
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",  # UUID
    r"^[0-9a-f]{40}$",  # SHA-1
    r"^[0-9a-f]{64}$",  # SHA-256
    r"^[0-9a-f]{128}$",  # SHA-512
    r"^[0-9a-f]{32}$",  # MD5
]

# ---------------------------------------------------------------------------
# Project identifier defaults
# ---------------------------------------------------------------------------

PROJECT_METADATA_FILES: List[str] = [
    "package.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "gradle.properties",
    "composer.json",
    "Gemfile",
]

# ---------------------------------------------------------------------------
# Scanner limits
# ---------------------------------------------------------------------------

MAX_FILE_SIZE: int = 10 * 1024 * 1024  # 10 MB – skip larger files
DEFAULT_TEXT_EXTENSIONS: List[str] = [
    ".py",
    ".pyi",
    ".pyx",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".json",
    ".yaml",
    ".yml",
    ".md",
    ".rst",
    ".txt",
    ".sh",
    ".bash",
    ".zsh",
    ".toml",
    ".cfg",
    ".conf",
    ".ini",
    ".properties",
    ".html",
    ".css",
    ".scss",
    ".less",
    ".sql",
    ".graphql",
    ".proto",
    ".tf",
    ".hcl",
]

# ---------------------------------------------------------------------------
# Output defaults
# ---------------------------------------------------------------------------

DEFAULT_OUTPUT_DIR: str = os.path.join(os.getcwd(), "output")
MAX_TEMPLATE_CONTENT_LENGTH: int = 200_000  # chars


def validate_config() -> None:
    """Raise ConfigurationError if VALID_ROOT_DIRECTORIES is empty."""
    if not VALID_ROOT_DIRECTORIES:
        raise ConfigurationError(
            "VALID_ROOT_DIRECTORIES is empty.  Set it to one or more allowed "
            "root directories before invoking the template-extractor.  "
            "This is a mandatory safety constraint."
        )
