"""
JSON output formatter.
"""

import json
from ..rules.base import Finding


class JSONFormatter:
    """Format findings as JSON."""

    @classmethod
    def format(cls, findings: list, summary: dict) -> str:
        """
        Format findings as JSON.

        Args:
            findings: List of Finding objects
            summary: Summary dict from AuditEngine.get_summary()

        Returns:
            JSON string
        """
        output = {
            "cipilot_version": "1.0.0",
            "scan_result": {
                "risk_score": summary.get("risk_score", 100),
                "total_findings": summary.get("total_findings", 0),
                "scanned_files": summary.get("scanned_files", 0),
                "scan_duration_ms": summary.get("scan_duration_ms", 0),
                "severity_breakdown": summary.get("severity_counts", {}),
                "platform_breakdown": summary.get("platform_counts", {}),
            },
            "findings": [f.to_dict() for f in findings],
        }
        return json.dumps(output, indent=2, ensure_ascii=False)
