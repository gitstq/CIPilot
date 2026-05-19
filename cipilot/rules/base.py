"""
Security rule definitions for CIPilot.
Each rule has an id, severity, description, platform applicability, and detection logic.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Security finding severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Platform(Enum):
    """Supported CI/CD platforms."""
    GITHUB_ACTIONS = "github_actions"
    GITLAB_CI = "gitlab_ci"
    JENKINS = "jenkins"
    ALL = "all"


@dataclass
class Finding:
    """Represents a single security finding."""
    rule_id: str
    rule_name: str
    severity: Severity
    description: str
    file_path: str
    line_number: int = 0
    column: int = 0
    remediation: str = ""
    platform: str = ""
    raw_content: str = ""
    confidence: str = "high"  # high, medium, low

    @property
    def severity_color(self) -> str:
        """Return ANSI color code for severity."""
        colors = {
            Severity.CRITICAL: "\033[91m",  # Red
            Severity.HIGH: "\033[93m",      # Yellow
            Severity.MEDIUM: "\033[96m",    # Cyan
            Severity.LOW: "\033[92m",       # Green
            Severity.INFO: "\033[94m",      # Blue
        }
        return colors.get(self.severity, "\033[0m")

    @property
    def severity_icon(self) -> str:
        """Return emoji icon for severity."""
        icons = {
            Severity.CRITICAL: "🔴",
            Severity.HIGH: "🟠",
            Severity.MEDIUM: "🟡",
            Severity.LOW: "🟢",
            Severity.INFO: "🔵",
        }
        return icons.get(self.severity, "⚪")

    def to_dict(self) -> dict:
        """Convert finding to dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "column": self.column,
            "remediation": self.remediation,
            "platform": self.platform,
            "raw_content": self.raw_content,
            "confidence": self.confidence,
        }


@dataclass
class Rule:
    """Base class for security rules."""
    rule_id: str
    name: str
    description: str
    severity: Severity
    platforms: list = field(default_factory=lambda: [Platform.ALL])
    remediation: str = ""
    references: list = field(default_factory=list)
    cwe_ids: list = field(default_factory=list)
    owasp_category: str = ""

    def check(self, content: str, file_path: str) -> list:
        """Check content for security issues. Override in subclasses."""
        raise NotImplementedError


# ─── Rule Registry ───────────────────────────────────────────────────────────

RULE_REGISTRY: dict[str, Rule] = {}


def register_rule(rule: Rule):
    """Register a rule in the global registry."""
    RULE_REGISTRY[rule.rule_id] = rule


def get_all_rules() -> dict[str, Rule]:
    """Get all registered rules."""
    return RULE_REGISTRY


def get_rules_for_platform(platform: str) -> dict[str, Rule]:
    """Get rules applicable to a specific platform."""
    return {
        rid: r for rid, r in RULE_REGISTRY.items()
        if Platform.ALL in r.platforms or platform in [p.value for p in r.platforms]
    }
