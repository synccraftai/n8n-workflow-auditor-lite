"""CLI entry point for n8n-workflow-auditor-lite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .auditor import audit_file, render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static 8-rule security & reliability auditor for n8n workflow JSON files.")
    parser.add_argument("target", help="Path to an n8n workflow .json file or directory")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--out", help="Optional output file path")
    parser.add_argument("--fail-under", type=int, default=0, help="Exit 1 if any workflow scores below threshold")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    files = sorted(target.rglob("*.json")) if target.is_dir() else [target]
    if not files:
        print(f"Error: no .json files found under {target}", file=sys.stderr)
        return 2

    reports = []
    for f in files:
        try:
            reports.extend(audit_file(f))
        except Exception as exc:
            print(f"Error parsing {f.name}: {exc}", file=sys.stderr)
            return 2

    output = json.dumps(reports, indent=2) if args.format == "json" else render_markdown(reports)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
    else:
        print(output)

    if any(r["score"] < args.fail_under for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
