"""
TUI (Terminal User Interface) formatter - interactive dashboard.
"""

import os
import sys
from ..rules.base import Finding, Severity


class TUIFormatter:
    """Interactive TUI dashboard for findings."""

    SEVERITY_ORDER = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]

    @classmethod
    def render_dashboard(cls, findings: list, summary: dict) -> str:
        """
        Render an interactive TUI dashboard.

        Args:
            findings: List of Finding objects
            summary: Summary dict from AuditEngine.get_summary()

        Returns:
            TUI dashboard string
        """
        lines = []
        w = cls._terminal_width()

        # Clear screen
        lines.append("\033[2J\033[H")

        # Title bar
        title = "🔒 CIPilot - CI/CD Security Dashboard"
        lines.append(f"\033[48;5;236m\033[38;5;255m {title:^{w-2}} \033[0m")
        lines.append("")

        # Stats row
        score = summary.get("risk_score", 100)
        total = summary.get("total_findings", 0)
        files = summary.get("scanned_files", 0)
        duration = summary.get("scan_duration_ms", 0)

        stats = f"  📊 Score: {score}/100  │  📁 Files: {files}  │  🚨 Issues: {total}  │  ⏱️  {duration}ms"
        lines.append(f"\033[48;5;240m\033[38;5;255m{stats:<{w}}\033[0m")
        lines.append("")

        # Risk gauge
        gauge = cls._build_gauge(score, w - 4)
        lines.append(f"  {gauge}")
        lines.append("")

        # Severity bars
        sev_counts = summary.get("severity_counts", {})
        lines.append("  ┌─ Severity Distribution ─────────────────────────────┐")

        max_count = max(sev_counts.values()) if sev_counts else 1
        bar_width = w - 30

        for sev in cls.SEVERITY_ORDER:
            count = sev_counts.get(sev.value, 0)
            bar_len = int((count / max(max_count, 1)) * bar_width) if max_count > 0 else 0
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}.get(sev.value, "⚪")
            bar = "█" * bar_len
            color = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[96m",
                     "low": "\033[92m", "info": "\033[94m"}.get(sev.value, "\033[0m")
            reset = "\033[0m"
            lines.append(f"  │ {icon} {sev.value.upper():<10} {color}{bar}{reset} {count:>4}  │")

        lines.append("  └──────────────────────────────────────────────────────┘")
        lines.append("")

        # Platform breakdown
        plat_counts = summary.get("platform_counts", {})
        if plat_counts:
            lines.append("  ┌─ Platform Breakdown ─────────────────────────────────┐")
            for plat, count in sorted(plat_counts.items(), key=lambda x: -x[1]):
                icon = {"github_actions": "🐙", "gitlab_ci": "🦊", "jenkins": "🔧", "all": "🌐"}.get(plat, "📦")
                lines.append(f"  │ {icon} {plat:<20} {count:>4} findings              │")
            lines.append("  └──────────────────────────────────────────────────────┘")
            lines.append("")

        # Top findings
        if findings:
            lines.append("  ┌─ Top Findings ───────────────────────────────────────┐")
            sorted_findings = sorted(
                findings, key=lambda f: cls.SEVERITY_ORDER.index(f.severity) if f.severity in cls.SEVERITY_ORDER else 99
            )[:min(10, len(findings))]

            for i, f in enumerate(sorted_findings, 1):
                icon = f.severity_icon
                lines.append(f"  │ {icon} [{f.rule_id}] {f.rule_name}")
                lines.append(f"  │   📄 {f.file_path}:{f.line_number}")
                if i < len(sorted_findings):
                    lines.append(f"  │")

            lines.append("  └──────────────────────────────────────────────────────┘")
            lines.append("")

        # Footer
        lines.append(f"  \033[90mCIPilot v1.0.0 | Zero Dependencies | {len(findings)} findings across {files} files\033[0m")
        lines.append("")

        return "\n".join(lines)

    @classmethod
    def render_finding_detail(cls, finding: Finding) -> str:
        """Render detailed view of a single finding."""
        lines = []
        w = cls._terminal_width()

        lines.append(f"\033[2J\033[H")
        lines.append(f"  {finding.severity_icon} Finding Detail: {finding.rule_id}")
        lines.append(f"  {'─' * (w - 4)}")
        lines.append(f"  Rule:      {finding.rule_name}")
        lines.append(f"  Severity:  {finding.severity.value.upper()}")
        lines.append(f"  File:      {finding.file_path}")
        lines.append(f"  Line:      {finding.line_number}")
        lines.append(f"  Platform:  {finding.platform}")
        lines.append(f"  Confidence: {finding.confidence}")
        lines.append("")
        lines.append(f"  Description:")
        lines.append(f"  {finding.description}")
        lines.append("")
        if finding.remediation:
            lines.append(f"  💡 Remediation:")
            lines.append(f"  {finding.remediation}")
        lines.append("")
        if finding.raw_content:
            lines.append(f"  Raw Content:")
            lines.append(f"  {finding.raw_content[:200]}")
        lines.append("")

        return "\n".join(lines)

    @staticmethod
    def _terminal_width() -> int:
        """Get terminal width."""
        try:
            return os.get_terminal_size().columns
        except (OSError, ValueError):
            return 80

    @staticmethod
    def _build_gauge(score: int, width: int) -> str:
        """Build a visual risk gauge."""
        filled = int((score / 100) * width)
        empty = width - filled

        if score >= 80:
            color = "\033[92m"
            label = "GOOD"
        elif score >= 60:
            color = "\033[93m"
            label = "MODERATE"
        elif score >= 40:
            color = "\033[96m"
            label = "WARNING"
        else:
            color = "\033[91m"
            label = "CRITICAL"

        reset = "\033[0m"
        bar = f"{color}{'█' * filled}{reset}{'░' * empty}"
        return f"  Risk: [{bar}] {score}/100 [{label}]"
