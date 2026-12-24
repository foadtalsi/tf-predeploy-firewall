"""Judge a pull request by the settings of the branch it targets.

The configuration and the rule pack are files of the repository, so a pull request can change
them. Read from its own branch, `ignore_rules: [public_exposure]` would silence the very finding
that pull request adds. When a branch modifies one of these files, the version it started from is
used, and the new one applies once merged.
"""

from __future__ import annotations

import argparse
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .. import diff


@contextmanager
def settings_of_the_base_branch(arguments: argparse.Namespace) -> Iterator[list[str]]:
    """Point `--config` and `--rules` at their version on the base branch for the time of a scan
    that compares two refs. Yield one message per file the branch modifies."""
    if arguments.full_repo_scan or arguments.staged or arguments.uncommitted:
        # These scans check someone's own work, with no base branch to protect.
        yield []
        return

    branch_point = diff.merge_base(arguments.repo_dir, arguments.base_ref, arguments.head_ref)
    messages: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        for option in ("config", "rules"):
            path = getattr(arguments, option)
            if not path:
                continue
            is_modified, base_content = version_before_the_branch(
                arguments.repo_dir, branch_point, Path(path)
            )
            if not is_modified:
                continue
            if base_content is None:
                messages.append(
                    f"{path} is new in this change: this scan runs without it, and it applies "
                    "once merged"
                )
                # Without a file, the default settings and the built-in rules apply.
                setattr(
                    arguments, option, str(Path(directory) / "none") if option == "config" else ""
                )
                continue
            messages.append(
                f"{path} is modified by this change: this scan uses the version of the base "
                "branch, and the new one applies once merged"
            )
            copy = Path(directory) / f"{option}.yml"
            copy.write_bytes(base_content)
            setattr(arguments, option, str(copy))
        yield messages


def version_before_the_branch(
    repo_dir: str, branch_point: str, path: Path
) -> tuple[bool, bytes | None]:
    """Whether the branch modifies this file, and its content where the branch started. A file
    outside the repository belongs to whoever runs the scan, and is never replaced."""
    root = diff.repository_root(repo_dir)
    if root is None:
        return False, None
    try:
        relative = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return False, None
    if not diff.is_commit(repo_dir, branch_point):
        # The scan itself explains a missing base ref.
        return False, None
    base_content = diff.show_file(repo_dir, branch_point, relative)
    current_content = path.read_bytes() if path.is_file() else None
    return current_content != base_content, base_content
