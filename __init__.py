"""
.pi skill: template-extractor

Exposes a Python-callable ``run()`` function that executes the full
extraction workflow.

Usage::

    from pi.skills.template_extractor import run

    templates = run(
        "/path/to/codebase",
        output_format="json",
        review=True,
    )

Also usable as a CLI via the console_scripts entry point:

    pi-template-extractor --source /path/to/codebase --json
"""

from __future__ import annotations

from pi.skills.template_extractor.orchestrator import run, run_cli

__all__ = ["run", "run_cli"]
