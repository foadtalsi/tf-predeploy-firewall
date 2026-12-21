"""Read staged or working-tree changes for local scans before a commit or push."""

from __future__ import annotations

from pathlib import Path

from ..configfile import CONFIGURATION_PATHSPECS
from .git import (
    ChangedFile,
    GitError,
    _git_paths,
    deleted_files,
    head_file,
    read_worktree_file,
    show_file,
)


def staged_terraform_files(repo_dir: str) -> list[ChangedFile]:
    """Collect staged .tf and .tofu files with index contents as head and HEAD contents as base."""
    return _staged_files(repo_dir, CONFIGURATION_PATHSPECS)


def staged_terragrunt_files(repo_dir: str) -> list[ChangedFile]:
    """Collect staged terragrunt.hcl files using the same semantics as staged_terraform_files."""
    return _staged_files(repo_dir, ("**/terragrunt.hcl",))


def _staged_files(repo_dir: str, pathspecs: tuple[str, ...]) -> list[ChangedFile]:
    try:
        paths = _git_paths(
            repo_dir,
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--no-renames",
            "--diff-filter=d",
            "--",
            *pathspecs,
        )
    except GitError as exc:
        raise GitError(f"listing staged files: {exc}") from exc

    files: list[ChangedFile] = []
    for p in paths:
        # An empty ref reads the index, not the working tree, preserving selectively staged
        # contents. Staged deletions are not listed (--diff-filter=d).
        files.append(head_file(repo_dir, "", p, "HEAD"))
    return files


def uncommitted_terraform_files(repo_dir: str, against: str = "HEAD") -> list[ChangedFile]:
    """Collect .tf and .tofu files differing from `against` (HEAD by default), including untracked files,
    using on-disk contents as head.

    Against an older commit, such as where a branch left main, the result is everything the
    branch changes, committed or not.
    """
    return _uncommitted_files(repo_dir, CONFIGURATION_PATHSPECS, against)


def uncommitted_terragrunt_files(repo_dir: str, against: str = "HEAD") -> list[ChangedFile]:
    """Collect working-tree terragrunt.hcl changes using the same semantics as
    uncommitted_terraform_files.
    """
    return _uncommitted_files(repo_dir, ("**/terragrunt.hcl",), against)


def _uncommitted_files(
    repo_dir: str, pathspecs: tuple[str, ...], against: str = "HEAD"
) -> list[ChangedFile]:
    # Collect tracked changes when HEAD exists; untracked-file collection covers an empty
    # repository.
    try:
        tracked = _git_paths(
            repo_dir,
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--diff-filter=d",
            against,
            "--",
            *pathspecs,
        )
    except GitError:
        tracked = []

    # Git diff omits untracked files, so collect them separately while respecting .gitignore.
    try:
        untracked = _git_paths(
            repo_dir, "ls-files", "-z", "--others", "--exclude-standard", "--", *pathspecs
        )
    except GitError as exc:
        raise GitError(f"listing untracked files: {exc}") from exc

    files: list[ChangedFile] = []
    root = Path(repo_dir)
    for p in dict.fromkeys(tracked + untracked):
        # Deletions are not listed (--diff-filter=d), so a listed file must be readable.
        head, reason = read_worktree_file(root, p)
        if head is None:
            files.append(ChangedFile(path=p, read_error=reason))
            continue
        files.append(
            ChangedFile(path=p, head_content=head, base_content=show_file(repo_dir, against, p))
        )
    return files


def staged_deleted_terraform_files(repo_dir: str) -> list[ChangedFile]:
    """Collect the .tf and .tofu files whose deletion is staged."""
    return _deleted_since(repo_dir, "HEAD", "--cached")


def uncommitted_deleted_terraform_files(repo_dir: str, against: str = "HEAD") -> list[ChangedFile]:
    """Collect the .tf and .tofu files present at `against` and absent from the working tree."""
    return _deleted_since(repo_dir, against)


def _deleted_since(repo_dir: str, against: str, *options: str) -> list[ChangedFile]:
    arguments = ("--name-only", "-z", "--no-renames", "--diff-filter=D", against, "--")
    try:
        paths = _git_paths(repo_dir, "diff", *options, *arguments, *CONFIGURATION_PATHSPECS)
    except GitError:
        return []  # An empty repository: nothing could be deleted.
    return deleted_files(repo_dir, against, paths)
