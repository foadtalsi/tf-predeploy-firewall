"""Collect variable files and backend configuration files for each of the scanner's four scan modes."""

from __future__ import annotations

from collections.abc import Callable

from .git import (
    ChangedFile,
    _changed_paths_matching,
    _validate_refs,
    _walk,
    _without_base,
    head_file,
    merge_base,
)
from .local import _staged_files, _uncommitted_files

TFVARS_PATHSPECS = ("*.tfvars", "*.tfvars.json", "*.tfbackend")


def is_tfvars(path: str) -> bool:
    """Match variable-file paths when Git is not performing the path filtering."""
    return path.endswith((".tfvars", ".tfvars.json", ".tfbackend"))


def changed_tfvars_files(repo_dir: str, base_ref: str, head_ref: str) -> list[ChangedFile]:
    """Collect variable files changed between base_ref and head_ref."""
    _validate_refs(repo_dir, base_ref, head_ref)

    branch_point = merge_base(repo_dir, base_ref, head_ref)
    seen: set[str] = set()
    files: list[ChangedFile] = []
    for spec in TFVARS_PATHSPECS:
        for p in _changed_paths_matching(repo_dir, base_ref, head_ref, (spec,)):
            if p in seen:
                continue
            seen.add(p)
            files.append(head_file(repo_dir, head_ref, p, branch_point))
    return files


def staged_tfvars_files(repo_dir: str) -> list[ChangedFile]:
    """Collect staged variable-file changes."""
    return _multi_spec(repo_dir, lambda directory, spec: _staged_files(directory, (spec,)))


def uncommitted_tfvars_files(repo_dir: str, against: str = "HEAD") -> list[ChangedFile]:
    """Collect variable files differing from `against`, including untracked files."""
    return _multi_spec(
        repo_dir, lambda directory, spec: _uncommitted_files(directory, (spec,), against)
    )


def _multi_spec(
    repo_dir: str, collect: Callable[[str, str], list[ChangedFile]]
) -> list[ChangedFile]:
    seen: set[str] = set()
    out: list[ChangedFile] = []
    for spec in TFVARS_PATHSPECS:
        for f in collect(repo_dir, spec):
            if f.path in seen:
                continue
            seen.add(f.path)
            out.append(f)
    return out


def all_tfvars_files(repo_dir: str) -> list[ChangedFile]:
    """Collect all variable files for a full-repository audit."""
    return _without_base(_walk(repo_dir, lambda p: is_tfvars(p.name)))
