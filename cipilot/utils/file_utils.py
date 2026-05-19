"""
File utility functions.
"""

import os


def find_ci_files(directory: str, recursive: bool = True) -> list:
    """
    Find all CI/CD configuration files in a directory.

    Args:
        directory: Directory to search
        recursive: Whether to search subdirectories

    Returns:
        List of file paths
    """
    ci_files = []

    if not os.path.isdir(directory):
        return ci_files

    for root, dirs, files in os.walk(directory):
        # Check for GitHub Actions workflows
        if ".github" in dirs:
            wf_dir = os.path.join(root, ".github", "workflows")
            if os.path.isdir(wf_dir):
                for f in os.listdir(wf_dir):
                    if f.endswith((".yml", ".yaml")):
                        ci_files.append(os.path.join(wf_dir, f))

        # Check for GitLab CI
        for f in files:
            if f in (".gitlab-ci.yml", ".gitlab-ci.yaml", "Jenkinsfile"):
                ci_files.append(os.path.join(root, f))

        if not recursive:
            break

    return ci_files


def read_file(file_path: str) -> str:
    """
    Read file content with error handling.

    Args:
        file_path: Path to the file

    Returns:
        File content as string, or empty string on error
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except (IOError, OSError):
        return ""
