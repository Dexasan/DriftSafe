import argparse
import json
from pathlib import Path

from .analyzer import analyze, to_sarif


def main() -> None:
    parser = argparse.ArgumentParser(description="Review PostgreSQL migrations before production does")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--fail-on", choices=["error", "warning", "never"], default="error")
    args = parser.parse_args()
    all_findings = []
    for path in args.paths:
        findings = analyze(path.read_text(encoding="utf-8"))
        all_findings.extend((path, finding) for finding in findings)
    if args.format == "json":
        print(json.dumps([{"path": str(path), **finding.__dict__} for path, finding in all_findings], indent=2))
    elif args.format == "sarif":
        runs = []
        for path in args.paths:
            runs.extend(to_sarif(str(path), [item for item_path, item in all_findings if item_path == path])["runs"])
        print(json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}, indent=2))
    else:
        for path, finding in all_findings:
            print(f"{path}:{finding.line}  {finding.severity.upper():7} {finding.rule}  {finding.title}")
            print(f"  {finding.detail}\n  Fix: {finding.remediation}")
        print(f"\n{len(all_findings)} finding(s) across {len(args.paths)} migration(s)")
    levels = {"note": 1, "warning": 2, "error": 3}
    threshold = {"never": 99, "warning": 2, "error": 3}[args.fail_on]
    raise SystemExit(1 if any(levels[item.severity] >= threshold for _, item in all_findings) else 0)
