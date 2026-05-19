#!/usr/bin/env python3
"""
CIPilot - Lightweight CI/CD Pipeline Security Intelligent Audit Engine
轻量级CI/CD流水线安全智能审计引擎

Usage:
    cipilot scan <path> [path2 ...]  Scan CI/CD files or directories
    cipilot scan --dir <directory>   Scan all CI/CD files in a directory
    cipilot list-rules              List all security rules
    cipilot version                 Show version info

Options:
    -f, --format FORMAT    Output format: cli, json, sarif, markdown, tui [default: cli]
    -o, --output FILE      Write output to file
    -v, --verbose          Enable verbose output
    -s, --severity LEVEL   Minimum severity: critical, high, medium, low, info [default: info]
    --no-color             Disable colored output
    --ignore RULE          Ignore specific rule(s) (comma-separated)
"""

import sys
import os
import argparse

# Add parent directory to path for direct execution
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cipilot.analyzers.engine import AuditEngine
from cipilot.formatters.cli import CLIFormatter
from cipilot.formatters.json_fmt import JSONFormatter
from cipilot.formatters.sarif import SARIFFormatter
from cipilot.formatters.tui import TUIFormatter
from cipilot.formatters.markdown import MarkdownFormatter
from cipilot.rules.base import Severity, get_all_rules
from cipilot.utils.version import get_version


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        prog="cipilot",
        description="🔒 CIPilot - Lightweight CI/CD Pipeline Security Intelligent Audit Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  cipilot scan .github/workflows/          Scan GitHub Actions workflows
  cipilot scan .gitlab-ci.yml              Scan GitLab CI config
  cipilot scan Jenkinsfile                 Scan Jenkinsfile
  cipilot scan . --format json             Scan all CI/CD files, output JSON
  cipilot scan . --format sarif -o report  Scan and output SARIF to file
  cipilot scan . --format tui              Scan with TUI dashboard
  cipilot list-rules                       List all security rules
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan CI/CD files for security issues")
    scan_parser.add_argument("paths", nargs="+", help="Files or directories to scan")
    scan_parser.add_argument("-f", "--format", choices=["cli", "json", "sarif", "markdown", "tui"],
                             default="cli", help="Output format (default: cli)")
    scan_parser.add_argument("-o", "--output", help="Write output to file")
    scan_parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    scan_parser.add_argument("-s", "--severity",
                             choices=["critical", "high", "medium", "low", "info"],
                             default="info", help="Minimum severity to report (default: info)")
    scan_parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    scan_parser.add_argument("--ignore", help="Ignore specific rule(s) (comma-separated)")

    # List rules command
    list_parser = subparsers.add_parser("list-rules", help="List all security rules")
    list_parser.add_argument("--platform", choices=["github_actions", "gitlab_ci", "jenkins", "all"],
                             default="all", help="Filter by platform")

    # Version command
    subparsers.add_parser("version", help="Show version info")

    return parser.parse_args()


def filter_findings(findings: list, min_severity: str, ignore_rules: list = None) -> list:
    """Filter findings by severity and ignored rules."""
    severity_order = ["info", "low", "medium", "high", "critical"]
    min_idx = severity_order.index(min_severity) if min_severity in severity_order else 0

    filtered = []
    for f in findings:
        sev_idx = severity_order.index(f.severity.value) if f.severity.value in severity_order else 0
        if sev_idx >= min_idx:
            if ignore_rules and f.rule_id in ignore_rules:
                continue
            filtered.append(f)

    return filtered


def cmd_scan(args):
    """Execute scan command."""
    engine = AuditEngine(verbose=args.verbose)

    # Run scan
    findings = engine.run(args.paths, verbose=args.verbose)

    # Filter findings
    ignore_rules = args.ignore.split(",") if args.ignore else []
    findings = filter_findings(findings, args.severity, ignore_rules)

    # Get summary
    summary = engine.get_summary()

    # Format output
    no_color = args.no_color
    if no_color:
        os.environ["NO_COLOR"] = "1"

    if args.format == "cli":
        output = CLIFormatter.format(findings, summary)
    elif args.format == "json":
        output = JSONFormatter.format(findings, summary)
    elif args.format == "sarif":
        output = SARIFFormatter.format(findings, summary)
    elif args.format == "markdown":
        output = MarkdownFormatter.format(findings, summary)
    elif args.format == "tui":
        output = TUIFormatter.render_dashboard(findings, summary)
    else:
        output = CLIFormatter.format(findings, summary)

    # Write output
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"✅ Report saved to {args.output}")
    else:
        print(output)

    # Exit code based on findings
    critical_count = summary["severity_counts"].get("critical", 0)
    high_count = summary["severity_counts"].get("high", 0)
    if critical_count > 0:
        sys.exit(2)
    elif high_count > 0:
        sys.exit(1)
    else:
        sys.exit(0)


def cmd_list_rules(args):
    """Execute list-rules command."""
    # Ensure rules are registered
    from cipilot.rules.github_actions import register_github_actions_rules
    from cipilot.rules.gitlab_ci import register_gitlab_ci_rules
    from cipilot.rules.jenkins import register_jenkins_rules
    from cipilot.rules.common import register_common_rules
    register_github_actions_rules()
    register_gitlab_ci_rules()
    register_jenkins_rules()
    register_common_rules()

    rules = get_all_rules()

    print("\n🔒 CIPilot Security Rules\n")
    print(f"{'Rule ID':<10} {'Severity':<12} {'Name':<35} {'Platforms'}")
    print("─" * 90)

    for rule_id, rule in sorted(rules.items()):
        platforms = ", ".join([p.value for p in rule.platforms])
        if args.platform != "all" and args.platform not in platforms:
            continue

        sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}.get(rule.severity.value, "⚪")
        print(f"{sev_icon} {rule_id:<8} {rule.severity.value:<12} {rule.name:<35} {platforms}")

    print(f"\n  Total: {len(rules)} rules\n")


def cmd_version(args):
    """Execute version command."""
    print(f"\n  🔒 CIPilot v{get_version()}")
    print(f"  Lightweight CI/CD Pipeline Security Intelligent Audit Engine")
    print(f"  轻量级CI/CD流水线安全智能审计引擎")
    print(f"  Zero Dependencies | Multi-Platform | 25+ Rules\n")


def main():
    """Main entry point."""
    args = parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "list-rules":
        cmd_list_rules(args)
    elif args.command == "version":
        cmd_version(args)
    else:
        print(__doc__)
        sys.exit(0)


if __name__ == "__main__":
    main()
