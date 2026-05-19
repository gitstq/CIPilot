"""
GitLab CI specific security rules.
Covers: injection, secret exposure, runner abuse, pipeline manipulation.
"""

import re
from .base import (
    Rule, Severity, Platform, Finding, register_rule
)


class GitLabCIRules:
    """Security rules for GitLab CI/CD pipelines."""

    @staticmethod
    def check_secret_exposure(content: str, file_path: str) -> list:
        """
        GL001: Detect potential secret exposure in .gitlab-ci.yml.
        Secrets may be logged, passed in plain text, or stored in artifacts.
        """
        findings = []
        lines = content.split("\n")

        dangerous_patterns = [
            (r'echo\s+\$[A-Z_]*SECRET', "Secret echoed to logs"),
            (r'echo\s+\$[A-Z_]*TOKEN', "Token echoed to logs"),
            (r'echo\s+\$[A-Z_]*KEY', "Key echoed to logs"),
            (r'echo\s+\$[A-Z_]*PASSWORD', "Password echoed to logs"),
            (r'printenv.*(?:SECRET|TOKEN|KEY|PASSWORD)', "Secret printed via printenv"),
            (r'curl.*\$[A-Z_]*(?:SECRET|TOKEN|KEY|PASSWORD)', "Secret in curl command"),
            (r'wget.*\$[A-Z_]*(?:SECRET|TOKEN|KEY|PASSWORD)', "Secret in wget command"),
            (r'CI_JOB_TOKEN\s+.*(?:echo|print|log)', "CI job token logged"),
            (r'artifacts:.*(?:reports|paths).*\$[A-Z_]*(?:SECRET|TOKEN)', "Secret in artifacts"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for pattern, desc in dangerous_patterns:
                if re.search(pattern, stripped, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="GL001",
                        rule_name="Secret Exposure",
                        severity=Severity.CRITICAL,
                        description=f"Potential secret exposure in GitLab CI: {desc}. "
                                    f"Secrets may be leaked through job logs or artifacts.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Use GitLab CI/CD variables (masked/protected) instead of "
                                   "passing secrets directly. Never echo secrets.",
                        platform="gitlab_ci",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_shell_injection(content: str, file_path: str) -> list:
        """
        GL002: Detect shell injection via untrusted CI/CD variables.
        """
        findings = []
        lines = content.split("\n")

        dangerous_vars = [
            r'\$CI_COMMIT_MESSAGE',
            r'\$CI_MERGE_REQUEST_TITLE',
            r'\$CI_MERGE_REQUEST_DESCRIPTION',
            r'\$CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME',
            r'\$CI_PIPELINE_SOURCE',
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            script_match = re.match(r'-?\s*(?:script|before_script|after_script):\s*\|', stripped)
            if script_match:
                continue

            # Check for untrusted vars in script blocks
            for var in dangerous_vars:
                if re.search(var, stripped):
                    # Check if it's in a script context
                    if re.search(r'(?:script|before_script|after_script)', content[:content.index(stripped)] if stripped in content else "", re.IGNORECASE):
                        findings.append(Finding(
                            rule_id="GL002",
                            rule_name="Shell Injection",
                            severity=Severity.HIGH,
                            description=f"Untrusted CI/CD variable '{var}' used in script context. "
                                        f"Malicious input could lead to command injection.",
                            file_path=file_path,
                            line_number=i,
                            remediation="Validate and sanitize CI/CD variables before use. "
                                       "Use GitLab's predefined variable masking.",
                            platform="gitlab_ci",
                            raw_content=stripped[:200],
                            confidence="high",
                        ))
        return findings

    @staticmethod
    def check_insecure_docker(content: str, file_path: str) -> list:
        """
        GL003: Detect insecure Docker configurations in GitLab CI.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            # Check for privileged docker
            if re.search(r'docker:\s*privileged:\s*true', stripped, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="GL003",
                    rule_name="Privileged Docker Execution",
                    severity=Severity.HIGH,
                    description="Docker executor running in privileged mode. "
                                "This provides full host access and is a security risk.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Avoid privileged mode. Use 'docker-in-docker' with TLS or "
                               "use Kubernetes executor with pod security policies.",
                    platform="gitlab_ci",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

            # Check for docker socket mount
            if re.search(r'/var/run/docker\.sock', stripped):
                findings.append(Finding(
                    rule_id="GL003",
                    rule_name="Docker Socket Mount",
                    severity=Severity.HIGH,
                    description="Docker socket mounted in container. "
                                "This allows container escape and host compromise.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Use Docker-in-Docker with TLS authentication instead of "
                               "mounting the host Docker socket.",
                    platform="gitlab_ci",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

        return findings

    @staticmethod
    def check_unprotected_tags(content: str, file_path: str) -> list:
        """
        GL004: Detect deployment jobs without tag protection.
        """
        findings = []
        lines = content.split("\n")

        has_deploy = False
        has_tags = False
        has_only = False

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'(?:deploy|production|release)', stripped, re.IGNORECASE):
                has_deploy = True

            if re.match(r'tags:', stripped):
                has_tags = True

            if re.match(r'only:', stripped):
                has_only = True

            if re.match(r'only:\s*-\s*tags', stripped):
                has_tags = True

        if has_deploy and not has_tags:
            findings.append(Finding(
                rule_id="GL004",
                rule_name="Unprotected Deployment",
                severity=Severity.MEDIUM,
                description="Deployment job found without tag protection. "
                            "Any branch push could trigger deployment.",
                file_path=file_path,
                line_number=0,
                remediation="Add tag-based protection: 'only: - tags' and use "
                           "GitLab protected tags/environments.",
                platform="gitlab_ci",
                raw_content="",
                confidence="medium",
            ))

        return findings

    @staticmethod
    def check_disabled_ssl(content: str, file_path: str) -> list:
        """
        GL005: Detect disabled SSL verification.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            if re.search(r'GIT_SSL_NO_VERIFY\s*=\s*["\']?1', stripped) or \
               re.search(r'--insecure', stripped) or \
               re.search(r'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']?0', stripped) or \
               re.search(r'PYTHONHTTPSVERIFY\s*=\s*["\']?0', stripped) or \
               re.search(r'REQUESTS_CA_BUNDLE\s*=\s*["\']?""', stripped) or \
               re.search(r'GIT_SSL_NO_VERIFY\s*=\s*["\']?true', stripped, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="GL005",
                    rule_name="SSL Verification Disabled",
                    severity=Severity.HIGH,
                    description="SSL/TLS verification is disabled. "
                                "This enables man-in-the-middle attacks.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Enable SSL verification. Use proper CA certificates. "
                               "For internal services, add CA to trust store instead.",
                    platform="gitlab_ci",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

        return findings

    @staticmethod
    def check_artifact_exposure(content: str, file_path: str) -> list:
        """
        GL006: Detect sensitive data in artifacts.
        """
        findings = []
        lines = content.split("\n")

        sensitive_artifact_patterns = [
            (r'artifacts:.*paths:.*\.env', "Environment files in artifacts"),
            (r'artifacts:.*paths:.*credentials', "Credential files in artifacts"),
            (r'artifacts:.*paths:.*\.pem', "PEM key files in artifacts"),
            (r'artifacts:.*paths:.*\.key', "Key files in artifacts"),
            (r'artifacts:.*paths:.*secret', "Secret files in artifacts"),
            (r'artifacts:.*paths:.*id_rsa', "SSH key files in artifacts"),
            (r'artifacts:.*paths:.*\.keystore', "Keystore files in artifacts"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for pattern, desc in sensitive_artifact_patterns:
                if re.search(pattern, stripped, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="GL006",
                        rule_name="Sensitive Artifact",
                        severity=Severity.HIGH,
                        description=f"Potentially sensitive file in artifacts: {desc}. "
                                    f"Artifacts are downloadable by users with access.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Remove sensitive files from artifacts. "
                                   "Use GitLab secure files or CI variables for secrets.",
                        platform="gitlab_ci",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))

        return findings

    @staticmethod
    def check_unpinned_images(content: str, file_path: str) -> list:
        """
        GL007: Detect unpinned Docker images.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            image_match = re.match(r'image:\s*(.+)', stripped)
            if not image_match:
                continue

            image_ref = image_match.group(1).strip()

            # Check for unpinned images (using :latest or no tag)
            if re.match(r'^[\w./-]+(?::latest)?$', image_ref) and ':latest' in image_ref:
                findings.append(Finding(
                    rule_id="GL007",
                    rule_name="Unpinned Docker Image",
                    severity=Severity.MEDIUM,
                    description=f"Docker image '{image_ref}' uses ':latest' tag. "
                                f"Builds may become non-reproducible.",
                    file_path=file_path,
                    line_number=i,
                    remediation=f"Pin image to a specific digest: {image_ref.split(':')[0]}@sha256:<digest>",
                    platform="gitlab_ci",
                    raw_content=stripped[:200],
                    confidence="medium",
                ))
            elif ':' not in image_ref and '@' not in image_ref:
                findings.append(Finding(
                    rule_id="GL007",
                    rule_name="Unpinned Docker Image",
                    severity=Severity.MEDIUM,
                    description=f"Docker image '{image_ref}' has no tag. "
                                f"Defaults to ':latest' which may change unexpectedly.",
                    file_path=file_path,
                    line_number=i,
                    remediation=f"Pin image to a specific version: {image_ref}:<version>",
                    platform="gitlab_ci",
                    raw_content=stripped[:200],
                    confidence="medium",
                ))

        return findings

    @staticmethod
    def check_when_manual_deploy(content: str, file_path: str) -> list:
        """
        GL008: Detect auto-deploy without manual approval for production.
        """
        findings = []
        lines = content.split("\n")

        in_job = False
        job_name = ""
        has_manual = False
        has_deploy_keyword = False
        job_start_line = 0

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            # Detect job definition
            if not stripped.startswith(" ") and not stripped.startswith("-") and \
               not stripped.startswith("#") and stripped and ":" in stripped and \
               not stripped.startswith(("image:", "services:", "stages:", "variables:",
                                        "cache:", "before_script:", "after_script:",
                                        "default:", "include:", "workflow:")):
                if in_job and has_deploy_keyword and not has_manual:
                    findings.append(Finding(
                        rule_id="GL008",
                        rule_name="Auto-Deploy Without Approval",
                        severity=Severity.MEDIUM,
                        description=f"Job '{job_name}' appears to be a deployment job without "
                                    f"manual approval (when: manual).",
                        file_path=file_path,
                        line_number=job_start_line,
                        remediation="Add 'when: manual' to production deployment jobs, "
                                   "or use GitLab protected environments.",
                        platform="gitlab_ci",
                        raw_content="",
                        confidence="medium",
                    ))

                in_job = True
                job_name = stripped.rstrip(":")
                has_manual = False
                has_deploy_keyword = False
                job_start_line = i

            if re.search(r'(?:deploy|production|release|publish)', stripped, re.IGNORECASE):
                has_deploy_keyword = True

            if re.search(r'when:\s*manual', stripped, re.IGNORECASE):
                has_manual = True

        # Check last job
        if in_job and has_deploy_keyword and not has_manual:
            findings.append(Finding(
                rule_id="GL008",
                rule_name="Auto-Deploy Without Approval",
                severity=Severity.MEDIUM,
                description=f"Job '{job_name}' appears to be a deployment job without "
                            f"manual approval (when: manual).",
                file_path=file_path,
                line_number=job_start_line,
                remediation="Add 'when: manual' to production deployment jobs.",
                platform="gitlab_ci",
                raw_content="",
                confidence="medium",
            ))

        return findings


def register_gitlab_ci_rules():
    """Register all GitLab CI security rules."""
    register_rule(Rule(
        rule_id="GL001",
        name="Secret Exposure",
        description="Detects potential secret exposure in GitLab CI",
        severity=Severity.CRITICAL,
        platforms=[Platform.GITLAB_CI],
        remediation="Use GitLab CI/CD variables (masked/protected)",
        cwe_ids=["CWE-532", "CWE-798"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="GL002",
        name="Shell Injection",
        description="Detects shell injection via untrusted CI/CD variables",
        severity=Severity.HIGH,
        platforms=[Platform.GITLAB_CI],
        remediation="Validate and sanitize CI/CD variables before use",
        cwe_ids=["CWE-78", "CWE-94"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="GL003",
        name="Insecure Docker Configuration",
        description="Detects insecure Docker configurations in GitLab CI",
        severity=Severity.HIGH,
        platforms=[Platform.GITLAB_CI],
        remediation="Avoid privileged mode and Docker socket mounts",
        cwe_ids=["CWE-250"],
        owasp_category="A05:2021 - Security Misconfiguration",
    ))

    register_rule(Rule(
        rule_id="GL004",
        name="Unprotected Deployment",
        description="Detects deployment jobs without tag protection",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITLAB_CI],
        remediation="Add tag-based protection and use protected environments",
        cwe_ids=["CWE-862"],
        owasp_category="A01:2021 - Broken Access Control",
    ))

    register_rule(Rule(
        rule_id="GL005",
        name="SSL Verification Disabled",
        description="Detects disabled SSL verification",
        severity=Severity.HIGH,
        platforms=[Platform.GITLAB_CI],
        remediation="Enable SSL verification and use proper CA certificates",
        cwe_ids=["CWE-319"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="GL006",
        name="Sensitive Artifact",
        description="Detects sensitive data in CI artifacts",
        severity=Severity.HIGH,
        platforms=[Platform.GITLAB_CI],
        remediation="Remove sensitive files from artifacts",
        cwe_ids=["CWE-532"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="GL007",
        name="Unpinned Docker Image",
        description="Detects unpinned Docker images",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITLAB_CI],
        remediation="Pin image to a specific version or digest",
        cwe_ids=["CWE-829"],
        owasp_category="A06:2021 - Vulnerable and Outdated Components",
    ))

    register_rule(Rule(
        rule_id="GL008",
        name="Auto-Deploy Without Approval",
        description="Detects auto-deploy without manual approval",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITLAB_CI],
        remediation="Add 'when: manual' to production deployment jobs",
        cwe_ids=["CWE-862"],
        owasp_category="A01:2021 - Broken Access Control",
    ))
