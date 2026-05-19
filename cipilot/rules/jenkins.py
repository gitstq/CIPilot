"""
Jenkins specific security rules.
Covers: Groovy injection, credential handling, agent security, pipeline abuse.
"""

import re
from .base import (
    Rule, Severity, Platform, Finding, register_rule
)


class JenkinsRules:
    """Security rules for Jenkins pipelines (Jenkinsfile)."""

    @staticmethod
    def check_groovy_injection(content: str, file_path: str) -> list:
        """
        JK001: Detect potential Groovy injection in Jenkins pipelines.
        Untrusted input used in Groovy evaluate/shell/bat steps.
        """
        findings = []
        lines = content.split("\n")

        dangerous_patterns = [
            (r'eval\s*\(\s*\$', "Groovy eval() with variable"),
            (r'sh\s*["\'].*\$\{?\w+', "Shell step with interpolated variable"),
            (r'bat\s*["\'].*\$\{?\w+', "Batch step with interpolated variable"),
            (r'powershell\s*["\'].*\$\{?\w+', "PowerShell step with interpolated variable"),
            (r'groovysh\s*.*\$\{?\w+', "Groovy shell with variable"),
            (r'load\s*["\'].*\$\{?\w+', "Dynamic script loading with variable"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in dangerous_patterns:
                if re.search(pattern, stripped):
                    findings.append(Finding(
                        rule_id="JK001",
                        rule_name="Groovy/Shell Injection",
                        severity=Severity.CRITICAL,
                        description=f"Potential injection: {desc}. "
                                    f"Untrusted input in script execution steps can lead to RCE.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Use parameter validation. Avoid string interpolation in "
                                   "script steps. Use the 'catchError' step for error handling.",
                        platform="jenkins",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_credential_exposure(content: str, file_path: str) -> list:
        """
        JK002: Detect credential exposure in Jenkinsfile.
        """
        findings = []
        lines = content.split("\n")

        dangerous_patterns = [
            (r'(?:password|secret|token|api_key|apikey)\s*=\s*["\'][^"\']{8,}["\']', "Hardcoded credential"),
            (r'(?:username|user)\s*=\s*["\'][^"\']+["\'].*(?:password|pass)\s*=\s*["\']', "Hardcoded username/password"),
            (r'withCredentials.*string.*variable:\s*["\'].*(?:echo|println|print)', "Credential printed to log"),
            (r'echo.*\$[A-Z_]*(?:PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL)', "Secret echoed to log"),
            (r'println.*\$[A-Z_]*(?:PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL)', "Secret printed to log"),
            (r'writeFile.*text:\s*["\'].*\$[A-Z_]*(?:PASSWORD|SECRET|TOKEN)', "Secret written to file"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in dangerous_patterns:
                if re.search(pattern, stripped, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="JK002",
                        rule_name="Credential Exposure",
                        severity=Severity.CRITICAL,
                        description=f"Potential credential exposure: {desc}.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Use Jenkins Credentials binding. Never hardcode secrets. "
                                   "Use 'withCredentials' block for secret handling.",
                        platform="jenkins",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_insecure_agent(content: str, file_path: str) -> list:
        """
        JK003: Detect insecure agent configurations.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            # Check for 'any' agent
            if re.search(r'agent\s+any', stripped):
                findings.append(Finding(
                    rule_id="JK003",
                    rule_name="Unrestricted Agent",
                    severity=Severity.MEDIUM,
                    description="Pipeline uses 'agent any', which may schedule on any available agent "
                                "including those with elevated privileges.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Specify a specific agent label or use agent none with explicit "
                               "node allocations for sensitive steps.",
                    platform="jenkins",
                    raw_content=stripped[:200],
                    confidence="medium",
                ))

            # Check for privileged containers
            if re.search(r'privileged:\s*true', stripped, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="JK003",
                    rule_name="Privileged Container",
                    severity=Severity.HIGH,
                    description="Pipeline uses privileged container. "
                                "This provides full host access.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Remove privileged mode. Use specific capabilities instead.",
                    platform="jenkins",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

        return findings

    @staticmethod
    def check_script_approval_bypass(content: str, file_path: str) -> list:
        """
        JK004: Detect patterns that may bypass script security.
        """
        findings = []
        lines = content.split("\n")

        dangerous_patterns = [
            (r'Script\.class\.forName', "Reflection-based class loading"),
            (r'GroovyClassLoader', "Dynamic Groovy class loading"),
            (r'Class\.forName', "Reflection class loading"),
            (r'Method\.invoke', "Reflection method invocation"),
            (r'Runtime\.getRuntime\(\)\.exec', "Direct runtime execution"),
            (r'ProcessBuilder', "Process builder (may bypass sandbox)"),
            (r'new\s+File\s*\(\s*["\']/', "Absolute file path access"),
            (r'System\.getProperty', "System property access"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            for pattern, desc in dangerous_patterns:
                if re.search(pattern, stripped):
                    findings.append(Finding(
                        rule_id="JK004",
                        rule_name="Script Security Bypass",
                        severity=Severity.HIGH,
                        description=f"Potential script security bypass: {desc}. "
                                    f"This may escape the Jenkins sandbox.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Avoid reflection and runtime execution in pipeline scripts. "
                                   "Use Jenkins shared libraries for complex logic.",
                        platform="jenkins",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_unsafe_http(content: str, file_path: str) -> list:
        """
        JK005: Detect unsafe HTTP operations.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            # Check for HTTP (not HTTPS) URLs
            if re.search(r'http://(?!localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)', stripped):
                findings.append(Finding(
                    rule_id="JK005",
                    rule_name="Insecure HTTP URL",
                    severity=Severity.LOW,
                    description="Non-HTTPS URL detected. Data may be transmitted in plain text.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Use HTTPS URLs for all external communications.",
                    platform="jenkins",
                    raw_content=stripped[:200],
                    confidence="low",
                ))

        return findings


def register_jenkins_rules():
    """Register all Jenkins security rules."""
    register_rule(Rule(
        rule_id="JK001",
        name="Groovy/Shell Injection",
        description="Detects potential Groovy/shell injection in Jenkins pipelines",
        severity=Severity.CRITICAL,
        platforms=[Platform.JENKINS],
        remediation="Use parameter validation; avoid string interpolation in script steps",
        cwe_ids=["CWE-78", "CWE-94"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="JK002",
        name="Credential Exposure",
        description="Detects credential exposure in Jenkinsfile",
        severity=Severity.CRITICAL,
        platforms=[Platform.JENKINS],
        remediation="Use Jenkins Credentials binding; never hardcode secrets",
        cwe_ids=["CWE-532", "CWE-798"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="JK003",
        name="Insecure Agent Configuration",
        description="Detects insecure agent configurations",
        severity=Severity.MEDIUM,
        platforms=[Platform.JENKINS],
        remediation="Specify specific agent labels; avoid privileged containers",
        cwe_ids=["CWE-250"],
        owasp_category="A05:2021 - Security Misconfiguration",
    ))

    register_rule(Rule(
        rule_id="JK004",
        name="Script Security Bypass",
        description="Detects patterns that may bypass Jenkins script security",
        severity=Severity.HIGH,
        platforms=[Platform.JENKINS],
        remediation="Avoid reflection and runtime execution in pipeline scripts",
        cwe_ids=["CWE-250", "CWE-94"],
        owasp_category="A05:2021 - Security Misconfiguration",
    ))

    register_rule(Rule(
        rule_id="JK005",
        name="Insecure HTTP URL",
        description="Detects unsafe HTTP operations",
        severity=Severity.LOW,
        platforms=[Platform.JENKINS],
        remediation="Use HTTPS URLs for all external communications",
        cwe_ids=["CWE-319"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))
