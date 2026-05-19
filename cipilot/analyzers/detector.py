"""
Platform detector - identifies CI/CD platform from file names and content.
"""

import os
import re


class PlatformDetector:
    """Detects CI/CD platform from file path and content."""

    PLATFORM_PATTERNS = {
        "github_actions": {
            "file_patterns": [
                r"\.github/workflows/[^/]+\.ya?ml$",
                r"\.github/actions/[^/]+/action\.ya?ml$",
            ],
            "content_patterns": [
                r"^name:\s*.+",
                r"^on:\s*",
                r"^permissions:",
                r"^\s+runs-on:",
                r"^\s+uses:\s*[\w-]+/[\w-]+@",
                r"^\s+steps:",
                r"^\s+jobs:",
            ],
            "min_content_matches": 2,
        },
        "gitlab_ci": {
            "file_patterns": [
                r"^\.gitlab-ci\.ya?ml$",
                r"\.gitlab/ci/[^/]+\.ya?ml$",
            ],
            "content_patterns": [
                r"^stages:\s*",
                r"^\w+:\s*$",
                r"^\s+script:\s*",
                r"^\s+image:\s*",
                r"^\s+tags:\s*",
                r"^\s+only:\s*",
                r"^\s+artifacts:",
                r"^\s+variables:",
                r"^\s+services:",
                r"^\s+before_script:",
                r"^\s+cache:",
                r"include:",
            ],
            "min_content_matches": 2,
        },
        "jenkins": {
            "file_patterns": [
                r"^Jenkinsfile$",
                r"^jenkins/[^/]+\.groovy$",
            ],
            "content_patterns": [
                r"pipeline\s*\{",
                r"^\s*agent\s+",
                r"^\s*stages\s*\{",
                r"^\s*steps\s*\{",
                r"^\s*stage\s*\(",
                r"^\s*node\s*\(",
                r"^\s*withCredentials",
                r"^\s*sh\s*['\"]",
                r"^\s*bat\s*['\"]",
                r"^\s*post\s*\{",
            ],
            "min_content_matches": 2,
        },
    }

    @classmethod
    def detect(cls, file_path: str, content: str = "") -> str:
        """
        Detect the CI/CD platform for a given file.

        Args:
            file_path: Path to the CI/CD configuration file
            content: Optional file content for content-based detection

        Returns:
            Platform name (github_actions, gitlab_ci, jenkins) or "unknown"
        """
        basename = os.path.basename(file_path)
        normalized_path = file_path.replace("\\", "/")

        # First, try file path pattern matching
        for platform, config in cls.PLATFORM_PATTERNS.items():
            for pattern in config["file_patterns"]:
                if re.search(pattern, normalized_path) or re.search(pattern, basename):
                    return platform

        # Fall back to content-based detection
        if content:
            for platform, config in cls.PLATFORM_PATTERNS.items():
                matches = 0
                for pattern in config["content_patterns"]:
                    if re.search(pattern, content, re.MULTILINE):
                        matches += 1
                if matches >= config["min_content_matches"]:
                    return platform

        return "unknown"

    @classmethod
    def detect_all(cls, file_paths: list, contents: dict = None) -> dict:
        """
        Detect platform for multiple files.

        Args:
            file_paths: List of file paths
            contents: Optional dict mapping file paths to contents

        Returns:
            Dict mapping file paths to detected platforms
        """
        results = {}
        for fp in file_paths:
            content = contents.get(fp, "") if contents else ""
            results[fp] = cls.detect(fp, content)
        return results
