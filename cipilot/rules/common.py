"""
Cross-platform security rules applicable to all CI/CD systems.
Covers: general security anti-patterns, secrets detection, best practices.
"""

import re
from .base import (
    Rule, Severity, Platform, Finding, register_rule
)


class CommonRules:
    """Cross-platform CI/CD security rules."""

    @staticmethod
    def check_hardcoded_secrets(content: str, file_path: str) -> list:
        """
        CP001: Detect hardcoded secrets, API keys, tokens in CI/CD files.
        """
        findings = []
        lines = content.split("\n")

        secret_patterns = [
            (r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']?[a-zA-Z0-9]{20,}["\']?', "API key"),
            (r'(?:secret[_-]?key|secretkey)\s*[:=]\s*["\']?[a-zA-Z0-9]{20,}["\']?', "Secret key"),
            (r'(?:access[_-]?token|accesstoken)\s*[:=]\s*["\']?[a-zA-Z0-9._-]{20,}["\']?', "Access token"),
            (r'(?:private[_-]?key|privatekey)\s*[:=]\s*["\']?-----BEGIN', "Private key"),
            (r'(?:auth[_-]?token|authtoken)\s*[:=]\s*["\']?[a-zA-Z0-9._-]{20,}["\']?', "Auth token"),
            (r'(?:password|passwd|pwd)\s*[:=]\s*["\'][^"\'\s]{6,}["\']', "Password"),
            (r'(?:aws_access_key_id)\s*[:=]\s*["\']?AKIA[0-9A-Z]{16}["\']?', "AWS Access Key"),
            (r'(?:aws_secret_access_key)\s*[:=]\s*["\']?[a-zA-Z0-9/+=]{40}["\']?', "AWS Secret Key"),
            (r'(?:ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9]{36,}', "GitHub Token"),
            (r'glpat-[a-zA-Z0-9\-_]{20,}', "GitLab PAT"),
            (r'xox[bpas]-[a-zA-Z0-9\-_]{20,}', "Slack Token"),
            (r'AKIA[0-9A-Z]{16}', "AWS Key ID"),
            (r'AIza[0-9A-Za-z\-_]{35}', "Google API Key"),
            (r'hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+', "Slack Webhook"),
            (r'-----BEGIN\s+(?:RSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----', "Private Key Block"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in secret_patterns:
                if re.search(pattern, stripped, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="CP001",
                        rule_name="Hardcoded Secret",
                        severity=Severity.CRITICAL,
                        description=f"Hardcoded {desc} detected in CI/CD configuration. "
                                    f"This is a critical security risk.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Move secrets to CI/CD platform's secret management. "
                                   "Use environment variables or secret stores.",
                        platform="all",
                        raw_content=stripped[:100],  # Don't include actual secret value
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_insecure_commands(content: str, file_path: str) -> list:
        """
        CP002: Detect inherently insecure commands.
        """
        findings = []
        lines = content.split("\n")

        insecure_commands = [
            (r'chmod\s+777', "World-writable permissions (chmod 777)"),
            (r'chmod\s+-R\s+777', "Recursive world-writable permissions"),
            (r'curl\s+.*\|\s*(?:bash|sh|zsh)', "Remote script execution via curl|bash"),
            (r'wget\s+.*\|\s*(?:bash|sh|zsh)', "Remote script execution via wget|bash"),
            (r'pip\s+install\s+--trusted-host', "pip with trusted host (MITM risk)"),
            (r'npm\s+install\s+--registry\s+http://', "npm with insecure registry"),
            (r'git\s+clone\s+http://(?!localhost|127\.0\.0\.1)', "Git clone over HTTP"),
            (r'ssh\s+.*-o\s+StrictHostKeyChecking\s*=\s*no', "SSH with host key verification disabled"),
            (r'ssh\s+.*-o\s+UserKnownHostsFile\s*=\s*/dev/null', "SSH with known hosts disabled"),
            (r'rm\s+-rf\s+/', "Dangerous recursive delete from root"),
            (r'rm\s+-rf\s+\*', "Dangerous recursive delete all"),
            (r'dd\s+if=.*of=/dev/', "Direct disk write"),
            (r'mkfs\.', "Filesystem formatting"),
            (r'>\s*/dev/sd[a-z]', "Direct block device write"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in insecure_commands:
                if re.search(pattern, stripped):
                    findings.append(Finding(
                        rule_id="CP002",
                        rule_name="Insecure Command",
                        severity=Severity.HIGH,
                        description=f"Insecure command detected: {desc}.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Review and replace with secure alternatives. "
                                   "Use proper authentication and verification.",
                        platform="all",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_disabled_security(content: str, file_path: str) -> list:
        """
        CP003: Detect disabled security features.
        """
        findings = []
        lines = content.split("\n")

        disabled_security = [
            (r'--no-verify', "Git verification disabled"),
            (r'--skip-ssl', "SSL verification skipped"),
            (r'--insecure', "Insecure mode enabled"),
            (r'SECURITY=disabled', "Security explicitly disabled"),
            (r'CSRF_DISABLED\s*=\s*True', "CSRF protection disabled"),
            (r'DEBUG\s*=\s*True', "Debug mode enabled (may expose sensitive info)"),
            (r'ALLOWED_HOSTS\s*=\s*\["\*"\]', "Django ALLOWED_HOSTS wildcard"),
            (r'CORS_ALLOW_ALL', "CORS allows all origins"),
            (r'npm\s+install\s+--legacy-peer-deps', "Legacy peer deps (may introduce vulnerabilities)"),
            (r'force:\s*true', "Force flag (may bypass safety checks)"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in disabled_security:
                if re.search(pattern, stripped, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="CP003",
                        rule_name="Security Feature Disabled",
                        severity=Severity.MEDIUM,
                        description=f"Security feature disabled: {desc}.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Enable security features. Use proper configuration for CI/CD environments.",
                        platform="all",
                        raw_content=stripped[:200],
                        confidence="medium",
                    ))
        return findings

    @staticmethod
    def check_temp_file_leaks(content: str, file_path: str) -> list:
        """
        CP004: Detect sensitive data written to temp files.
        """
        findings = []
        lines = content.split("\n")

        temp_patterns = [
            (r'(?:echo|print|write).*>(?:/tmp|/var/tmp)', "Sensitive data to temp file"),
            (r'tee\s+(?:/tmp|/var/tmp)', "Output to temp file"),
            (r'writeFile.*(?:/tmp|/var/tmp)', "Write to temp file"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in temp_patterns:
                if re.search(pattern, stripped):
                    # Check if the data being written contains sensitive keywords
                    if re.search(r'(?:secret|token|key|password|credential|auth)', stripped, re.IGNORECASE):
                        findings.append(Finding(
                            rule_id="CP004",
                            rule_name="Sensitive Data in Temp File",
                            severity=Severity.MEDIUM,
                            description=f"Sensitive data may be written to temp file: {desc}. "
                                        f"Temp files may be readable by other users/processes.",
                            file_path=file_path,
                            line_number=i,
                            remediation="Use secure temp file creation with restricted permissions. "
                                       "Clean up temp files after use.",
                            platform="all",
                            raw_content=stripped[:200],
                            confidence="medium",
                        ))
        return findings

    @staticmethod
    def check_dependency_confusion(content: str, file_path: str) -> list:
        """
        CP005: Detect potential dependency confusion risks.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("*"):
                continue

            # Check for internal package references without registry scope
            if re.search(r'(?:npm|yarn|pnpm)\s+install\s+--registry', stripped):
                if 'http://' in stripped:
                    findings.append(Finding(
                        rule_id="CP005",
                        rule_name="Dependency Confusion Risk",
                        severity=Severity.MEDIUM,
                        description="Package installation from insecure HTTP registry. "
                                    "May lead to dependency confusion or supply chain attack.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Use scoped registries with authentication. "
                                   "Use HTTPS for all package registries.",
                        platform="all",
                        raw_content=stripped[:200],
                        confidence="medium",
                    ))
        return findings


def register_common_rules():
    """Register all cross-platform security rules."""
    register_rule(Rule(
        rule_id="CP001",
        name="Hardcoded Secret",
        description="Detects hardcoded secrets, API keys, tokens in CI/CD files",
        severity=Severity.CRITICAL,
        platforms=[Platform.ALL],
        remediation="Move secrets to CI/CD platform's secret management",
        cwe_ids=["CWE-798", "CWE-259"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="CP002",
        name="Insecure Command",
        description="Detects inherently insecure commands",
        severity=Severity.HIGH,
        platforms=[Platform.ALL],
        remediation="Review and replace with secure alternatives",
        cwe_ids=["CWE-78", "CWE-94"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="CP003",
        name="Security Feature Disabled",
        description="Detects disabled security features",
        severity=Severity.MEDIUM,
        platforms=[Platform.ALL],
        remediation="Enable security features in CI/CD environments",
        cwe_ids=["CWE-319", "CWE-636"],
        owasp_category="A05:2021 - Security Misconfiguration",
    ))

    register_rule(Rule(
        rule_id="CP004",
        name="Sensitive Data in Temp File",
        description="Detects sensitive data written to temp files",
        severity=Severity.MEDIUM,
        platforms=[Platform.ALL],
        remediation="Use secure temp file creation with restricted permissions",
        cwe_ids=["CWE-532", "CWE-377"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="CP005",
        name="Dependency Confusion Risk",
        description="Detects potential dependency confusion risks",
        severity=Severity.MEDIUM,
        platforms=[Platform.ALL],
        remediation="Use scoped registries with authentication",
        cwe_ids=["CWE-829", "CWE-1357"],
        owasp_category="A06:2021 - Vulnerable and Outdated Components",
    ))
