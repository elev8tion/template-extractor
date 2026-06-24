# template-extractor

A **.pi agent skill** that scans a codebase, extracts reusable templates (whole
files and code blocks), comprehensively detects and sanitizes secrets/project
identifiers with mandatory human review, and outputs safe, structured templates
for future reuse.

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run (Python API)
python -c "
from pi.skills.template_extractor import run
import pi.skills.template_extractor.config as cfg
cfg.VALID_ROOT_DIRECTORIES = ['/path/to/codebase']
templates = run('/path/to/codebase', output_format='json', review=True)
print(f'Extracted {len(templates)} templates')
"

# Or via CLI
export VALID_ROOT_DIRECTORIES=/path/to/codebase
pi-template-extractor --source /path/to/codebase --json
```

## Mandatory Safety Constraint

**`VALID_ROOT_DIRECTORIES` must be explicitly configured before the skill will
scan anything.**  The default is an empty list.  Attempting to run without
setting it raises `ConfigurationError`.

Set it in `config.py` or at runtime:

```python
import pi.skills.template_extractor.config as cfg
cfg.VALID_ROOT_DIRECTORIES = ["/home/user/projects"]
```

## Parameters

| Parameter          | Type    | Default    | Description                                                    |
|--------------------|---------|------------|----------------------------------------------------------------|
| `source_dir`       | `str`   | *required* | Root directory to scan.                                        |
| `output_format`    | `str`   | `"json"`   | Output format: `json`, `yaml`, or `text`.                     |
| `review`           | `bool`  | `True`     | Enable interactive review of templates with secrets.           |
| `dry_run`          | `bool`  | `False`    | Print diffs but do not write output files.                     |
| `output_dir`       | `str`   | `$CWD/output` | Directory for output files (validated against path traversal). |
| `accept_all`       | `bool`  | `False`    | Skip interactive review; accept all templates.                 |
| `interactive_callback` | `callable` | `None` | Programmatic review callback.                               |

## Workflow

1. **Scan** – discovers files respecting nested `.gitignore`, skipping symlinks,
   detecting binary files (python-magic with fallback), and enforcing
   `VALID_ROOT_DIRECTORIES`.
2. **Secret Detection** – runs detect-secrets Python API (no subprocess) with
   fallback to regex + Shannon entropy analysis.  Custom regex rules catch
   API keys, connection strings, tokens, and PEM certificates.
3. **Extraction** – uses Tree-sitter parsers (Python, JS, TS, Go, Java) to
   extract top-level definitions; `yaml.safe_load` for YAML; JSON parsing for
   JSON.  Files with no registered extractor fall back to whole-file candidates.
4. **Sanitization** – replaces every detected secret with a unique placeholder
   (`{{SECRET_0}}`), emails with `{{EMAIL}}`, and substitutes project identifiers
   only in import paths / package declarations.  YAML sensitive-key values are
   replaced line-by-line, preserving comments and formatting.
5. **Interactive Review** – displays a summary (total templates, counts with/without
   secrets) and allows batch accept of zero-secret templates, individual accept/
   reject/view-diff, and placeholder modification.
6. **Output** – writes the template catalog and individual files to a validated
   output directory.

## Supported Languages

- **Python** – top-level `def` and `class` (including decorated).
- **JavaScript** – exported `function`, `class`, `const`/`let`/`var`.
- **TypeScript** – exported `function`, `class`, `interface`, `type`, `enum`.
- **Go** – exported (uppercase) `func` and `type` declarations.
- **Java** – `public class`, `public interface`, `public` methods.
- **JSON** – top-level keys as named blocks.
- **YAML** – top-level keys; formatting preserved.

## Dependencies

All dependencies must be installed before use:

```
pathspec>=0.11
detect-secrets>=1.5
python-magic>=0.4
pyyaml>=6.0
tree-sitter>=0.21
tree-sitter-python>=0.21
tree-sitter-javascript>=0.21
tree-sitter-typescript>=0.21
tree-sitter-go>=0.21
tree-sitter-java>=0.21
ruamel.yaml>=0.17
```

## Testing

```bash
python -m pytest .pi/skills/template-extractor/tests/
```

## Security Notes

- The skill **never** follows symlinks, preventing path traversal.
- `VALID_ROOT_DIRECTORIES` is empty by default; scanning is impossible until
  you explicitly allow directories.
- Secret detection runs multiple independent layers (detect-secrets, regex,
  entropy) to maximise coverage.
- Output directory is validated to prevent writing outside a safe root.
- Interactive review ensures a human validates every template containing
  secrets before output.
