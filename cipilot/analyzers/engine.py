"""
Core audit engine - orchestrates security analysis across all platforms.
"""

import os
import time
from typing import Optional

from .detector import PlatformDetector
from ..rules.base import Finding, Severity, get_all_rules
from ..rules.github_actions import GitHubActionsRules, register_github_actions_rules
from ..rules.gitlab_ci import GitLabCIRules, register_gitlab_ci_rules
from ..rules.jenkins import JenkinsRules, register_jenkins_rules
from ..rules.common import CommonRules, register_common_rules


class AuditEngine:
    """
    Core security audit engine for CI/CD pipelines.
    Coordinates rule registration, file analysis, and finding aggregation.
    """

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.findings: list = []
        self.scanned_files: list = []
        self.scan_start_time: float = 0
        self.scan_end_time: float = 0
        self._rules_registered = False

    def _ensure_rules_registered(self):
        """Register all rules if not already done."""
        if not self._rules_registered:
            register_github_actions_rules()
            register_gitlab_ci_rules()
            register_jenkins_rules()
            register_common_rules()
            self._rules_registered = True

    def scan_file(self, file_path: str, content: str = "") -> list:
        """
        Scan a single CI/CD configuration file for security issues.

        Args:
            file_path: Path to the file
            content: File content (will be read from disk if empty)

        Returns:
            List of Finding objects
        """
        self._ensure_rules_registered()

        if not content:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except (IOError, OSError) as e:
                if self.verbose:
                    print(f"  ⚠️  Cannot read file {file_path}: {e}")
                return []

        # Detect platform
        platform = PlatformDetector.detect(file_path, content)
        if platform == "unknown":
            if self.verbose:
                print(f"  ⏭️  Skipping {file_path} (unknown platform)")
            return []

        if self.verbose:
            print(f"  🔍 Scanning {file_path} [{platform}]")

        findings = []

        # Run platform-specific rules
        if platform == "github_actions":
            ga_rules = GitHubActionsRules()
            findings.extend(ga_rules.check_template_injection(content, file_path))
            findings.extend(ga_rules.check_credential_exposure(content, file_path))
            findings.extend(ga_rules.check_excessive_permissions(content, file_path))
            findings.extend(ga_rules.check_self_hosted_runner_abuse(content, file_path))
            findings.extend(ga_rules.check_dangerous_triggers(content, file_path))
            findings.extend(ga_rules.check_unpinned_actions(content, file_path))
            findings.extend(ga_rules.check_log_secrets(content, file_path))
            findings.extend(ga_rules.check_cache_poisoning(content, file_path))
            findings.extend(ga_rules.check_script_injection(content, file_path))
            findings.extend(ga_rules.check_dangerous_actions(content, file_path))

        elif platform == "gitlab_ci":
            gl_rules = GitLabCIRules()
            findings.extend(gl_rules.check_secret_exposure(content, file_path))
            findings.extend(gl_rules.check_shell_injection(content, file_path))
            findings.extend(gl_rules.check_insecure_docker(content, file_path))
            findings.extend(gl_rules.check_unprotected_tags(content, file_path))
            findings.extend(gl_rules.check_disabled_ssl(content, file_path))
            findings.extend(gl_rules.check_artifact_exposure(content, file_path))
            findings.extend(gl_rules.check_unpinned_images(content, file_path))
            findings.extend(gl_rules.check_when_manual_deploy(content, file_path))

        elif platform == "jenkins":
            jk_rules = JenkinsRules()
            findings.extend(jk_rules.check_groovy_injection(content, file_path))
            findings.extend(jk_rules.check_credential_exposure(content, file_path))
            findings.extend(jk_rules.check_insecure_agent(content, file_path))
            findings.extend(jk_rules.check_script_approval_bypass(content, file_path))
            findings.extend(jk_rules.check_unsafe_http(content, file_path))

        # Always run common rules
        common_rules = CommonRules()
        findings.extend(common_rules.check_hardcoded_secrets(content, file_path))
        findings.extend(common_rules.check_insecure_commands(content, file_path))
        findings.extend(common_rules.check_disabled_security(content, file_path))
        findings.extend(common_rules.check_temp_file_leaks(content, file_path))
        findings.extend(common_rules.check_dependency_confusion(content, file_path))

        self.scanned_files.append(file_path)
        self.findings.extend(findings)

        if self.verbose and findings:
            print(f"  🚨 Found {len(findings)} issue(s) in {file_path}")
        elif self.verbose:
            print(f"  ✅ No issues found in {file_path}")

        return findings

    def scan_directory(self, directory: str, recursive: bool = True) -> list:
        """
        Scan a directory for CI/CD configuration files.

        Args:
            directory: Directory path to scan
            recursive: Whether to scan subdirectories

        Returns:
            List of all findings
        """
        self._ensure_rules_registered()

        if not os.path.isdir(directory):
            if self.verbose:
                print(f"❌ Directory not found: {directory}")
            return []

        findings = []

        # CI/CD file patterns to look for
        target_files = [
            ".github/workflows",
            ".gitlab-ci.yml",
            ".gitlab-ci.yaml",
            "Jenkinsfile",
        ]

        for root, dirs, files in os.walk(directory):
            # Check for GitHub Actions workflows
            if ".github" in dirs and "workflows" in os.listdir(os.path.join(root, ".github")):
                wf_dir = os.path.join(root, ".github", "workflows")
                for wf_file in os.listdir(wf_dir):
                    if wf_file.endswith((".yml", ".yaml")):
                        wf_path = os.path.join(wf_dir, wf_file)
                        findings.extend(self.scan_file(wf_path))

            for f in files:
                fpath = os.path.join(root, f)
                basename = os.path.basename(f)

                if basename in ("Jenkinsfile", ".gitlab-ci.yml", ".gitlab-ci.yaml"):
                    findings.extend(self.scan_file(fpath))

            if not recursive:
                break

        return findings

    def scan_paths(self, paths: list) -> list:
        """
        Scan specific file paths or directories.

        Args:
            paths: List of file or directory paths

        Returns:
            List of all findings
        """
        all_findings = []
        for path in paths:
            if os.path.isfile(path):
                all_findings.extend(self.scan_file(path))
            elif os.path.isdir(path):
                all_findings.extend(self.scan_directory(path))
            else:
                if self.verbose:
                    print(f"⚠️  Path not found: {path}")
        return all_findings

    def get_summary(self) -> dict:
        """Get a summary of all findings."""
        severity_counts = {s: 0 for s in Severity}
        rule_counts = {}
        platform_counts = {}
        file_counts = {}

        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1
            platform_counts[f.platform] = platform_counts.get(f.platform, 0) + 1
            file_counts[f.file_path] = file_counts.get(f.file_path, 0) + 1

        # Calculate risk score (0-100)
        total = len(self.findings)
        if total == 0:
            risk_score = 100  # Perfect score
        else:
            weighted = (
                severity_counts.get(Severity.CRITICAL, 0) * 25 +
                severity_counts.get(Severity.HIGH, 0) * 15 +
                severity_counts.get(Severity.MEDIUM, 0) * 8 +
                severity_counts.get(Severity.LOW, 0) * 3 +
                severity_counts.get(Severity.INFO, 0) * 1
            )
            risk_score = max(0, 100 - weighted)

        return {
            "total_findings": total,
            "severity_counts": {s.value: c for s, c in severity_counts.items()},
            "rule_counts": rule_counts,
            "platform_counts": platform_counts,
            "file_counts": file_counts,
            "scanned_files": len(self.scanned_files),
            "risk_score": risk_score,
            "scan_duration_ms": round((self.scan_end_time - self.scan_start_time) * 1000, 2) if self.scan_end_time else 0,
        }

    def run(self, paths: list, verbose: bool = False) -> list:
        """
        Run a full audit scan.

        Args:
            paths: List of file or directory paths to scan
            verbose: Enable verbose output

        Returns:
            List of all findings
        """
        self.verbose = verbose
        self.findings = []
        self.scanned_files = []
        self.scan_start_time = time.time()

        self.scan_paths(paths)

        self.scan_end_time = time.time()
        return self.findings
