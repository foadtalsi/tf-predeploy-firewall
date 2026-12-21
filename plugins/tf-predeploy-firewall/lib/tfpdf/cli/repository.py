"""Identify the repository and the comparison base from arguments, CI variables or Git.

Kept apart from `forges`, which publishes results: a scan that publishes nothing, such as the MCP
server's, never loads the code that talks to GitHub or GitLab.
"""

from __future__ import annotations

import os

from .. import diff


def repo_full_name_from_env() -> str:
    """Return the CI repository identity used for license usage and waivers."""
    return os.environ.get("GITHUB_REPOSITORY") or os.environ.get("CI_PROJECT_PATH", "")


def repo_full_name(repo_dir: str = ".", override: str = "") -> str:
    """Resolve the repository from an explicit argument, CI variables, or the Git remote."""
    if override.strip():
        return override.strip()
    if from_ci := repo_full_name_from_env():
        return from_ci
    return _repo_path_from_remote_url(diff.remote_url(repo_dir))


def _repo_path_from_remote_url(url: str) -> str:
    """Extract owner/repository from a Git remote URL, or return an empty string."""
    url = url.strip().removesuffix("/")
    if not url:
        return ""
    url = url.removesuffix(".git")

    if "://" in url:
        _, _, after_scheme = url.partition("://")
        # The first slash separates the host (including user or port) from the repository path.
        _, separator, path = after_scheme.partition("/")
        if not separator:
            return ""
    else:
        host, separator, path = url.partition(":")
        # Reject local paths and Windows drive letters: they do not identify a hosted
        # repository.
        if not separator or "/" in host or len(host) == 1:
            return ""

    path = path.strip("/")
    # Require at least owner/repository to avoid reporting an invented identity.
    if "/" not in path:
        return ""
    return path


def default_base_ref() -> str:
    """Return the CI target branch with an origin/ prefix to match the fetched remote ref."""
    if v := os.environ.get("GITHUB_BASE_REF"):
        return "origin/" + v.removeprefix("origin/")
    if v := os.environ.get("CI_MERGE_REQUEST_TARGET_BRANCH_NAME"):
        return "origin/" + v
    return "origin/main"


def default_post_comment() -> bool:
    """Enable comments by default when the active code host has a token."""
    if os.environ.get("GITLAB_CI"):
        return bool(os.environ.get("TFPDF_GITLAB_TOKEN") or os.environ.get("GITLAB_TOKEN"))
    return bool(os.environ.get("GITHUB_TOKEN"))
