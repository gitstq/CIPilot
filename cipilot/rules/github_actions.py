"""
GitHub Actions specific security rules.
Covers: injection, credential exposure, permission issues, supply chain attacks.
"""

import re
from .base import (
    Rule, Severity, Platform, Finding, register_rule
)


class GitHubActionsRules:
    """Security rules for GitHub Actions workflows."""

    @staticmethod
    def check_template_injection(content: str, file_path: str) -> list:
        """
        CI001: Detect potential template injection via untrusted inputs in shell commands.
        Attackers can inject arbitrary code through PR titles, body, labels, etc.
        """
        findings = []
        lines = content.split("\n")

        # Patterns that indicate usage of GitHub context in shell
        dangerous_patterns = [
            (r'\$\{\{\s*github\.event\.(issue|pull_request)\.\w+\s*\}\}', "GitHub event context"),
            (r'\$\{\{\s*github\.head_ref\s*\}\}', "Head ref"),
            (r'\$\{\{\s*github\.event\.comment\.\w+\s*\}\}', "Comment content"),
            (r'\$\{\{\s*github\.event\.review\.\w+\s*\}\}', "Review content"),
            (r'\$\{\{\s*github\.event\.commits.*?\}\}', "Commit messages"),
            (r'\$\{\{\s*github\.event\.inputs\.\w+\s*\}\}', "Workflow inputs"),
        ]

        in_shell_block = False
        shell_run_line = 0

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            # Detect shell execution blocks
            if re.match(r'-?\s*run:\s*\|', stripped) or re.match(r'-?\s*run:\s*$', stripped):
                in_shell_block = True
                shell_run_line = i
                continue

            if in_shell_block:
                if stripped and not stripped.startswith("#") and not re.match(r'^\s', line) and ':' in stripped:
                    in_shell_block = False
                elif re.match(r'^\s+-?\s*run:', stripped):
                    shell_run_line = i

            # Single-line run
            run_match = re.match(r'-?\s*run:\s*(.+)', stripped)

            check_line = ""
            if run_match:
                check_line = run_match.group(1)
                shell_run_line = i
            elif in_shell_block and stripped and not stripped.startswith("#"):
                check_line = stripped

            if check_line:
                for pattern, desc in dangerous_patterns:
                    if re.search(pattern, check_line):
                        # Check if env is used for sanitization
                        block_start = max(0, shell_run_line - 5)
                        context = "\n".join(lines[block_start:shell_run_line + 3])
                        if "env:" not in context or "${{ secrets." not in context:
                            findings.append(Finding(
                                rule_id="CI001",
                                rule_name="Template Injection",
                                severity=Severity.CRITICAL,
                                description=f"Untrusted GitHub context ({desc}) used in shell execution without sanitization. "
                                            f"Attackers can inject arbitrary commands via PR metadata.",
                                file_path=file_path,
                                line_number=i,
                                remediation="Use environment variables to pass untrusted data: "
                                           "env: VAR_NAME: ${{ github.event.issue.title }}. "
                                           "Consider adding input validation.",
                                platform="github_actions",
                                raw_content=stripped[:200],
                                confidence="high",
                            ))
        return findings

    @staticmethod
    def check_credential_exposure(content: str, file_path: str) -> list:
        """
        CI002: Detect potential credential/secret exposure in workflow files.
        Secrets may be logged, passed to unsafe commands, or stored in artifacts.
        """
        findings = []
        lines = content.split("\n")

        dangerous_uses = [
            (r'echo.*\$\{\{\s*secrets\.\w+\s*\}\}', "Secret echoed to logs"),
            (r'print.*\$\{\{\s*secrets\.\w+\s*\}\}', "Secret printed to logs"),
            (r'curl.*\$\{\{\s*secrets\.\w+\s*\}\}', "Secret in curl command (may appear in process list)"),
            (r'wget.*\$\{\{\s*secrets\.\w+\s*\}\}', "Secret in wget command"),
            (r'LOG\s*=.*\$\{\{\s*secrets\.', "Secret assigned to log variable"),
            (r'DEBUG\s*=.*\$\{\{\s*secrets\.', "Secret in debug variable"),
            (r'upload-artifact.*path:.*\$\{\{\s*secrets\.', "Secret uploaded as artifact"),
            (r'GITHUB_TOKEN.*\$\{\{\s*secrets\.', "GITHUB_TOKEN usage outside of standard permissions"),
        ]

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for pattern, desc in dangerous_uses:
                if re.search(pattern, stripped, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="CI002",
                        rule_name="Credential Exposure",
                        severity=Severity.CRITICAL,
                        description=f"Potential credential exposure: {desc}. "
                                    f"Secrets may be leaked through logs, artifacts, or process listings.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Never log secrets. Use GitHub's built-in secret masking. "
                                   "Avoid passing secrets via command-line arguments.",
                        platform="github_actions",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
        return findings

    @staticmethod
    def check_excessive_permissions(content: str, file_path: str) -> list:
        """
        CI003: Detect overly permissive workflow permissions.
        Workflows should use minimum necessary permissions.
        """
        findings = []
        lines = content.split("\n")

        # Check for write-all permissions
        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'permissions:\s*write-all', stripped, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="CI003",
                    rule_name="Excessive Permissions",
                    severity=Severity.HIGH,
                    description="Workflow uses 'write-all' permissions, granting excessive access. "
                                "This violates the principle of least privilege.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Use minimal permissions: permissions: contents: read. "
                               "Grant specific permissions only where needed.",
                    platform="github_actions",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

            if re.search(r'permissions:\s*\'contents:\s*write\'', stripped) or \
               re.search(r'contents:\s*write', stripped):
                # Check if contents:write is actually needed
                if not any(kw in content.lower() for kw in ['create-release', 'push-tag', 'publish', 'deploy']):
                    findings.append(Finding(
                        rule_id="CI003",
                        rule_name="Excessive Permissions",
                        severity=Severity.MEDIUM,
                        description="Workflow requests 'contents: write' but may not need it. "
                                    "Review if this permission is actually required.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Remove 'contents: write' unless the workflow creates releases, "
                                   "pushes tags, or deploys.",
                        platform="github_actions",
                        raw_content=stripped[:200],
                        confidence="medium",
                    ))

        return findings

    @staticmethod
    def check_self_hosted_runner_abuse(content: str, file_path: str) -> list:
        """
        CI004: Detect potential self-hosted runner abuse vectors.
        Self-hosted runners can be compromised by malicious PRs.
        """
        findings = []
        lines = content.split("\n")

        # Check if PR triggers on self-hosted runners
        has_pr_trigger = False
        has_self_hosted = False
        trigger_line = 0
        runner_line = 0

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'on:\s*(pull_request|pull_request_target)', stripped):
                has_pr_trigger = True
                trigger_line = i

            if re.search(r'pull_request_target:', stripped):
                has_pr_trigger = True
                trigger_line = i

            if re.search(r'runs-on:\s*self-hosted', stripped, re.IGNORECASE):
                has_self_hosted = True
                runner_line = i

            if re.search(r'runs-on:\s*\[.*self-hosted', stripped, re.IGNORECASE):
                has_self_hosted = True
                runner_line = i

        if has_pr_trigger and has_self_hosted:
            findings.append(Finding(
                rule_id="CI004",
                rule_name="Self-Hosted Runner Abuse",
                severity=Severity.CRITICAL,
                description="Workflow triggers on pull requests and runs on self-hosted runner. "
                            "Malicious PRs can execute arbitrary code on your infrastructure.",
                file_path=file_path,
                line_number=runner_line,
                remediation="Use GitHub-hosted runners for PR-triggered workflows. "
                           "If self-hosted is required, use environment protection rules "
                           "and restrict PRs from forks.",
                platform="github_actions",
                raw_content=f"PR trigger at line {trigger_line}, self-hosted runner at line {runner_line}",
                confidence="high",
            ))

        return findings

    @staticmethod
    def check_dangerous_triggers(content: str, file_path: str) -> list:
        """
        CI005: Detect potentially dangerous workflow triggers.
        pull_request_target can execute code from untrusted forks.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'pull_request_target:', stripped):
                # Check if checkout is using the PR head
                if re.search(r'ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.ref', content):
                    findings.append(Finding(
                        rule_id="CI005",
                        rule_name="Dangerous Trigger with Untrusted Checkout",
                        severity=Severity.CRITICAL,
                        description="pull_request_target with PR head ref checkout. "
                                    "This executes untrusted code from fork PRs in your workflow context.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Avoid checking out PR head with pull_request_target. "
                                   "If needed, use a separate job with minimal permissions.",
                        platform="github_actions",
                        raw_content=stripped[:200],
                        confidence="high",
                    ))
                else:
                    findings.append(Finding(
                        rule_id="CI005",
                        rule_name="pull_request_target Usage",
                        severity=Severity.MEDIUM,
                        description="Workflow uses pull_request_target trigger. "
                                    "Ensure no untrusted code is executed in this context.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Review all actions used in this workflow. "
                                   "Only use actions from verified publishers.",
                        platform="github_actions",
                        raw_content=stripped[:200],
                        confidence="medium",
                    ))

            # Check for workflow_dispatch without approval
            if re.search(r'workflow_dispatch:', stripped):
                if 'environment:' not in content:
                    findings.append(Finding(
                        rule_id="CI005",
                        rule_name="Unprotected workflow_dispatch",
                        severity=Severity.LOW,
                        description="workflow_dispatch trigger without environment protection. "
                                    "Consider adding environment protection rules for sensitive workflows.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Add environment protection rules with required reviewers "
                                   "for production workflows.",
                        platform="github_actions",
                        raw_content=stripped[:200],
                        confidence="low",
                    ))

        return findings

    @staticmethod
    def check_unpinned_actions(content: str, file_path: str) -> list:
        """
        CI006: Detect unpinned or loosely pinned GitHub Actions.
        Actions should be pinned by commit SHA for supply chain security.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            # Match uses: references
            uses_match = re.match(r'-?\s*uses:\s*(.+)', stripped)
            if not uses_match:
                continue

            action_ref = uses_match.group(1).strip()

            # Skip local actions
            if action_ref.startswith('./'):
                continue

            # Check for unpinned (using @main, @master, @v4 without SHA)
            if re.match(r'^[\w-]+/[\w-]+@(main|master|latest|v\d+)$', action_ref):
                findings.append(Finding(
                    rule_id="CI006",
                    rule_name="Unpinned Action",
                    severity=Severity.HIGH,
                    description=f"Action '{action_ref}' is not pinned to a commit SHA. "
                                f"Supply chain attacks can modify the action to execute malicious code.",
                    file_path=file_path,
                    line_number=i,
                    remediation=f"Pin action to a specific commit SHA: {action_ref}@<commit-sha>. "
                               f"Use 'dependabot' or 'renovate' to keep pins updated.",
                    platform="github_actions",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

        return findings

    @staticmethod
    def check_log_secrets(content: str, file_path: str) -> list:
        """
        CI007: Detect GITHUB_TOKEN or other tokens in log output.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            # Check for steps that might leak tokens
            if re.search(r'step\.summary.*\$\{\{\s*(secrets\.|github\.token)', stripped, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="CI007",
                    rule_name="Token in Job Summary",
                    severity=Severity.MEDIUM,
                    description="Potential token/secret value written to job summary. "
                                "Job summaries may be visible to unauthorized users.",
                    file_path=file_path,
                    line_number=i,
                    remediation="Avoid writing secret values to job summaries. "
                               "Use masked values or confirmation indicators instead.",
                    platform="github_actions",
                    raw_content=stripped[:200],
                    confidence="medium",
                ))

        return findings

    @staticmethod
    def check_cache_poisoning(content: str, file_path: str) -> list:
        """
        CI008: Detect potential cache poisoning vectors.
        Caches shared across branches can be poisoned by PRs.
        """
        findings = []
        lines = content.split("\n")

        has_pr_trigger = bool(re.search(r'pull_request[_target]?\s*:', content))
        has_cache = False
        cache_line = 0

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'uses:\s*actions/cache@', stripped):
                has_cache = True
                cache_line = i

                # Check if cache scope is restricted
                if has_pr_trigger:
                    # Look for scope parameter
                    scope_start = max(0, i - 3)
                    scope_end = min(len(lines), i + 5)
                    scope_context = "\n".join(lines[scope_start:scope_end])

                    if 'scope:' not in scope_context.lower():
                        findings.append(Finding(
                            rule_id="CI008",
                            rule_name="Cache Poisoning Risk",
                            severity=Severity.MEDIUM,
                            description="PR-triggered workflow uses actions/cache without scope restriction. "
                                        "Malicious PRs could poison shared caches.",
                            file_path=file_path,
                            line_number=i,
                            remediation="Add 'scope: ${{ github.ref }}' to restrict cache scope. "
                                       "Consider using 'restore-keys' with branch-specific prefixes.",
                            platform="github_actions",
                            raw_content=stripped[:200],
                            confidence="medium",
                        ))

        return findings

    @staticmethod
    def check_script_injection(content: str, file_path: str) -> list:
        """
        CI009: Detect script injection through workflow variables.
        """
        findings = []
        lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            # Check for matrix values used unsafely
            if re.search(r'\$\{\{\s*matrix\.\w+\s*\}\}', stripped):
                run_match = re.match(r'-?\s*run:\s*(.+)', stripped)
                if run_match:
                    findings.append(Finding(
                        rule_id="CI009",
                        rule_name="Matrix Script Injection",
                        severity=Severity.MEDIUM,
                        description="Matrix variable used directly in shell command. "
                                    "If matrix values come from external sources, this could lead to injection.",
                        file_path=file_path,
                        line_number=i,
                        remediation="Validate matrix values before use. Consider using environment variables "
                                   "to pass matrix values to shell commands.",
                        platform="github_actions",
                        raw_content=stripped[:200],
                        confidence="medium",
                    ))

        return findings

    @staticmethod
    def check_dangerous_actions(content: str, file_path: str) -> list:
        """
        CI010: Detect usage of known dangerous or deprecated actions.
        """
        findings = []
        lines = content.split("\n")

        dangerous_actions = {
            "actions/checkout@v1": "Deprecated, use @v4",
            "actions/setup-python@v1": "Deprecated, use @v5",
            "actions/setup-node@v1": "Deprecated, use @v4",
            "actions/upload-artifact@v1": "Deprecated, use @v4",
            "actions/download-artifact@v1": "Deprecated, use @v4",
            "actions/cache@v1": "Deprecated, use @v4",
            "actions/github-script@v3": "Outdated, use @v7",
            "actions/create-release@v1": "Deprecated, use softprops/action-gh-release",
            "nschloe/action-cached-lfs-checkout": "Known supply chain risk",
        }

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            uses_match = re.match(r'-?\s*uses:\s*(.+)', stripped)
            if not uses_match:
                continue

            action_ref = uses_match.group(1).strip().split("@")[0]

            if action_ref in dangerous_actions:
                findings.append(Finding(
                    rule_id="CI010",
                    rule_name="Dangerous/Deprecated Action",
                    severity=Severity.MEDIUM,
                    description=f"Action '{action_ref}' is dangerous or deprecated: {dangerous_actions[action_ref]}",
                    file_path=file_path,
                    line_number=i,
                    remediation=f"Replace with a maintained alternative. {dangerous_actions[action_ref]}.",
                    platform="github_actions",
                    raw_content=stripped[:200],
                    confidence="high",
                ))

        return findings


def register_github_actions_rules():
    """Register all GitHub Actions security rules."""
    rules = GitHubActionsRules()

    register_rule(Rule(
        rule_id="CI001",
        name="Template Injection",
        description="Detects potential template injection via untrusted inputs in shell commands",
        severity=Severity.CRITICAL,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Use environment variables to pass untrusted data",
        cwe_ids=["CWE-94", "CWE-1336"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="CI002",
        name="Credential Exposure",
        description="Detects potential credential/secret exposure in workflow files",
        severity=Severity.CRITICAL,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Never log secrets; use GitHub's built-in secret masking",
        cwe_ids=["CWE-532", "CWE-798"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="CI003",
        name="Excessive Permissions",
        description="Detects overly permissive workflow permissions",
        severity=Severity.HIGH,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Use minimal permissions; grant specific permissions only where needed",
        cwe_ids=["CWE-265"],
        owasp_category="A01:2021 - Broken Access Control",
    ))

    register_rule(Rule(
        rule_id="CI004",
        name="Self-Hosted Runner Abuse",
        description="Detects potential self-hosted runner abuse vectors",
        severity=Severity.CRITICAL,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Use GitHub-hosted runners for PR-triggered workflows",
        cwe_ids=["CWE-94", "CWE-78"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="CI005",
        name="Dangerous Triggers",
        description="Detects potentially dangerous workflow triggers",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Review all actions used in workflow; use environment protection",
        cwe_ids=["CWE-94"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="CI006",
        name="Unpinned Action",
        description="Detects unpinned or loosely pinned GitHub Actions",
        severity=Severity.HIGH,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Pin action to a specific commit SHA",
        cwe_ids=["CWE-829", "CWE-1357"],
        owasp_category="A06:2021 - Vulnerable and Outdated Components",
    ))

    register_rule(Rule(
        rule_id="CI007",
        name="Token in Job Summary",
        description="Detects GITHUB_TOKEN or other tokens in log output",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Avoid writing secret values to job summaries",
        cwe_ids=["CWE-532"],
        owasp_category="A02:2021 - Cryptographic Failures",
    ))

    register_rule(Rule(
        rule_id="CI008",
        name="Cache Poisoning Risk",
        description="Detects potential cache poisoning vectors",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Add scope restriction to cache actions",
        cwe_ids=["CWE-502"],
        owasp_category="A08:2021 - Software and Data Integrity Failures",
    ))

    register_rule(Rule(
        rule_id="CI009",
        name="Script Injection",
        description="Detects script injection through workflow variables",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Validate variables before use in shell commands",
        cwe_ids=["CWE-78", "CWE-94"],
        owasp_category="A03:2021 - Injection",
    ))

    register_rule(Rule(
        rule_id="CI010",
        name="Dangerous/Deprecated Action",
        description="Detects usage of known dangerous or deprecated actions",
        severity=Severity.MEDIUM,
        platforms=[Platform.GITHUB_ACTIONS],
        remediation="Replace with maintained alternatives",
        cwe_ids=["CWE-829", "CWE-1357"],
        owasp_category="A06:2021 - Vulnerable and Outdated Components",
    ))
