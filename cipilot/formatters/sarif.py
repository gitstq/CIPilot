"""
SARIF output formatter - Static Analysis Results Interchange Format.
Compatible with GitHub Code Scanning.
"""

import json
from ..rules.base import Finding


class SARIFFormatter:
    """Format findings as SARIF (Static Analysis Results Interchange Format)."""

    SARIF_VERSION = "2.1.0"
    SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

    SEVERITY_MAP = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }

    @classmethod
    def format(cls, findings: list, summary: dict) -> str:
        """
        Format findings as SARIF.

        Args:
            findings: List of Finding objects
            summary: Summary dict from AuditEngine.get_summary()

        Returns:
            SARIF JSON string
        """
        # Group findings by rule
        rules_map = {}
        for f in findings:
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_name,
                    "shortDescription": {"text": f.rule_name},
                    "fullDescription": {"text": f.description},
                    "helpUri": f"https://github.com/gitstq/CIPilot#rules",
                    "properties": {
                        "security-severity": cls._severity_score(f.severity.value),
                    },
                    "defaultConfiguration": {
                        "level": cls.SEVERITY_MAP.get(f.severity.value, "warning"),
                    },
                }

        # Build results
        results = []
        for f in findings:
            result = {
                "ruleId": f.rule_id,
                "level": cls.SEVERITY_MAP.get(f.severity.value, "warning"),
                "message": {
                    "text": f.description,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file_path,
                            },
                            "region": {
                                "startLine": f.line_number or 1,
                                "startColumn": f.column or 1,
                            },
                        },
                    }
                ],
                "properties": {
                    "confidence": f.confidence,
                    "platform": f.platform,
                },
            }

            if f.remediation:
                result["fixes"] = [
                    {
                        "description": {"text": f.remediation},
                    }
                ]

            results.append(result)

        sarif = {
            "$schema": cls.SARIF_SCHEMA,
            "version": cls.SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CIPilot",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/gitstq/CIPilot",
                            "rules": list(rules_map.values()),
                        },
                    },
                    "results": results,
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "endTimeUtc": "2026-05-19T00:00:00Z",
                        }
                    ],
                }
            ],
        }

        return json.dumps(sarif, indent=2, ensure_ascii=False)

    @staticmethod
    def _severity_score(severity: str) -> str:
        """Convert severity to CVSS-like score."""
        scores = {
            "critical": "9.0",
            "high": "7.0",
            "medium": "4.0",
            "low": "1.0",
            "info": "0.0",
        }
        return scores.get(severity, "0.0")
