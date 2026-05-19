"""
CLI output formatter - colored terminal output.
"""

from ..rules.base import Finding, Severity


class CLIFormatter:
    """Format findings for terminal output with colors."""

    SEVERITY_ORDER = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]

    @classmethod
    def format(cls, findings: list, summary: dict, show_details: bool = True) -> str:
        """
        Format findings for CLI output.

        Args:
            findings: List of Finding objects
            summary: Summary dict from AuditEngine.get_summary()
            show_details: Whether to show detailed finding descriptions

        Returns:
            Formatted string for terminal output
        """
        lines = []

        # Header
        lines.append("")
        lines.append("╔══════════════════════════════════════════════════════════════╗")
        lines.append("║           🔒 CIPilot - CI/CD Security Audit Report          ║")
        lines.append("╚══════════════════════════════════════════════════════════════╝")
        lines.append("")

        # Risk Score
        score = summary.get("risk_score", 100)
        if score >= 80:
            score_color = "\033[92m"  # Green
            score_label = "GOOD"
        elif score >= 60:
            score_color = "\033[93m"  # Yellow
            score_label = "MODERATE"
        elif score >= 40:
            score_color = "\033[96m"  # Cyan
            score_label = "WARNING"
        else:
            score_color = "\033[91m"  # Red
            score_label = "CRITICAL"

        reset = "\033[0m"
        lines.append(f"  📊 Risk Score: {score_color}{score}{reset}/100 [{score_label}]")
        lines.append(f"  📁 Scanned Files: {summary.get('scanned_files', 0)}")
        lines.append(f"  🚨 Total Findings: {summary.get('total_findings', 0)}")
        lines.append(f"  ⏱️  Scan Duration: {summary.get('scan_duration_ms', 0)}ms")
        lines.append("")

        # Severity breakdown
        sev_counts = summary.get("severity_counts", {})
        lines.append("  ─── Severity Breakdown ─────────────────────────────────")
        for sev in cls.SEVERITY_ORDER:
            count = sev_counts.get(sev.value, 0)
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}.get(sev.value, "⚪")
            lines.append(f"  {icon} {sev.value.upper():<10} {count:>4}")
        lines.append("")

        if not findings:
            lines.append("  ✅ No security issues found! Your CI/CD pipelines look good.")
            lines.append("")
            return "\n".join(lines)

        # Findings by severity
        sorted_findings = sorted(findings, key=lambda f: cls.SEVERITY_ORDER.index(f.severity) if f.severity in cls.SEVERITY_ORDER else 99)

        lines.append("  ─── Detailed Findings ───────────────────────────────────")

        current_severity = None
        for finding in sorted_findings:
            if finding.severity != current_severity:
                current_severity = finding.severity
                lines.append("")
                lines.append(f"  {finding.severity_icon} {finding.severity.value.upper()}")

            lines.append(f"    [{finding.rule_id}] {finding.rule_name}")
            lines.append(f"    📄 {finding.file_path}:{finding.line_number}")
            if show_details:
                lines.append(f"    💬 {finding.description}")
                if finding.remediation:
                    lines.append(f"    💡 {finding.remediation}")
            lines.append("")

        # Footer
        lines.append("  ─── Summary ─────────────────────────────────────────────")
        lines.append(f"  🔒 CIPilot v1.0.0 | Zero Dependencies | Multi-Platform CI/CD Security Audit")
        lines.append("")

        return "\n".join(lines)
