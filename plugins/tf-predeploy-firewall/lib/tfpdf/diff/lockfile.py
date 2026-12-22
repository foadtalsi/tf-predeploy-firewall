"""Collect the provider lock files a change adds or modifies.

They are not scanned. They tell which provider versions a module runs with, and whether the
change under review is what set them.
"""

from __future__ import annotations

from ..providerversion import LOCK_FILE_NAME
from .git import ChangedFile, _changed_paths_matching, _validate_refs, head_file, merge_base
from .local import _staged_files, _uncommitted_files

_LOCK_FILE_PATHSPECS = (f"*{LOCK_FILE_NAME}",)


def changed_lock_files(repo_dir: str, base_ref: str, head_ref: str) -> list[ChangedFile]:
    """Collect lock files changed between base_ref and head_ref."""
    _validate_refs(repo_dir, base_ref, head_ref)
    branch_point = merge_base(repo_dir, base_ref, head_ref)
    return [
        head_file(repo_dir, head_ref, path, branch_point)
        for path in _changed_paths_matching(repo_dir, base_ref, head_ref, _LOCK_FILE_PATHSPECS)
    ]


def staged_lock_files(repo_dir: str) -> list[ChangedFile]:
    """Collect staged lock files."""
    return _staged_files(repo_dir, _LOCK_FILE_PATHSPECS)


def uncommitted_lock_files(repo_dir: str, against: str = "HEAD") -> list[ChangedFile]:
    """Collect lock files differing from `against`, including untracked ones."""
    return _uncommitted_files(repo_dir, _LOCK_FILE_PATHSPECS, against)
