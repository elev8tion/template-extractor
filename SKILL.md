---
name: template-extractor
description: >
  Scans a codebase, extracts reusable templates (whole files and code blocks),
  comprehensively detects and sanitizes secrets and project identifiers with
  mandatory human review, and outputs safe, structured templates for future reuse.
  Triggers on: extract templates, scan codebase for templates, template extraction,
  codebase template scan, sanitize codebase, detect secrets in codebase,
  extract reusable patterns, codebase audit for secrets.
---

# Template Extractor

Scans a codebase to extract reusable templates while detecting and sanitizing
secrets, API keys, tokens, connection strings, and project identifiers.

## Quick Start

```bash
# Install dependencies (one-time)
pip install -r ~/.pi/skills/template-extractor/requirements.txt

# Run via Python
python3 -c "
import pi.skills.template_extractor.config as cfg
cfg.VALID_ROOT_DIRECTORIES.extend(['/path/to/codebase'])

from pi.skills.template_extractor import run
templates = run('/path/to/codebase', output_format='json', review=True)
"
```

## Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `source_dir` | `str` | *required* | Root directory to scan |
| `output_format` | `str` | `"json"` | `json`, `yaml`, or `text` |
| `review` | `bool` | `True` | Interactive review of templates with secrets |
| `dry_run` | `bool` | `False` | Preview without saving files |
| `output_dir` | `str` | `$CWD/output` | Output directory |
| `accept_all` | `bool` | `False` | Skip review, accept all |

## Safety

- **VALID_ROOT_DIRECTORIES must be set** — empty by default; refuses to scan otherwise
- Symlinks are never followed
- `.gitignore` (nested) is fully respected
- Binary files are detected and excluded (python-magic + fallback)
- Output directory is validated to prevent path traversal
- Secrets detected via 3 independent layers: detect-secrets, custom regex, Shannon entropy

## Supported Languages

Python, JavaScript, TypeScript, Go, Java, JSON, YAML — with Tree-sitter AST extraction.
All other text files fall back to whole-file templates.
