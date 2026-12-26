"""n8n-workflow-auditor-lite: pure-stdlib static analyzer for n8n workflow JSONs."""

from .auditor import Finding, RULES, audit_file, audit_workflow, render_markdown

__all__ = ["Finding", "RULES", "audit_file", "audit_workflow", "render_markdown"]
__version__ = "0.1.0"
