"""Collect files changed between two Git references."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..configfile import CONFIGURATION_PATHSPECS, is_configuration

# Directories excluded from full-repository traversal.
_SKIP_DIRS = frozenset({".git", ".terraform"})


class GitError(RuntimeError):
    """A failed Git command with an actionable error message."""


@dataclass(slots=True)
class ChangedFile:
    """A changed file with contents from both the base and head revisions."""

    path: str
    head_content: bytes = b""
    # None when the file did not exist in the base revision.
    base_content: bytes | None = None
    #: Why the file's head revision could not be read, or empty when it was. A changed file
    #: that cannot be read is reported as unanalysed, never left out: skipping it would let a
    #: file named so that a lookup fails carry anything past the scan.
    read_error: str = ""
    #: The change deletes the file. Only its base revision means anything.
    deleted: bool = False


# Recognize Git ownership errors so they are not misreported as missing refs.
_DUBIOUS_OWNERSHIP = b"dubious ownership"


#: Settings that keep Git from running a command the scanned repository's configuration names
#: (a file system monitor, hooks, attribute filters and text conversion drivers): a pull request
#: cannot change .git/config, but a scanned working copy or an agent's repository can.
_READ_ONLY_GIT_CONFIG = (
    "-c",
    "safe.directory=*",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "diff.external=",
)


def _git(repo_dir: str, *args: str) -> subprocess.CompletedProcess[bytes]:
    """Run read-only Git commands with a nonpersistent safe.directory=* setting for mounted
    checkouts, and with every setting that could run a command switched off.
    """
    return subprocess.run(
        ["git", *_READ_ONLY_GIT_CONFIG, "-C", repo_dir, *args],
        capture_output=True,
        check=False,
    )


def _git_lines(repo_dir: str, *args: str) -> list[str]:
    """Run a Git subcommand and return its nonempty output lines."""
    p = _git(repo_dir, *args)
    if p.returncode != 0:
        raise GitError(
            f"git {' '.join(args)}: exit {p.returncode}\n"
            + p.stderr.decode("utf-8", errors="replace").strip()
        )
    return [ln for ln in p.stdout.decode("utf-8", errors="replace").strip().split("\n") if ln]


def _git_paths(repo_dir: str, *args: str) -> list[str]:
    """Run a Git subcommand given -z and return the paths it lists, exactly as named.

    Without -z, Git quotes a path holding a tab, a quote, a backslash or a non-ASCII byte
    ("\\303\\251.tf" for é.tf), and a path read from such a line names no file: the scan used
    to skip it without a word. NUL-separated output is the path itself, and the bytes are
    kept through surrogateescape, so a name that is not UTF-8 still reaches the file.
    """
    p = _git(repo_dir, *args)
    if p.returncode != 0:
        raise GitError(
            f"git {' '.join(args)}: exit {p.returncode}\n"
            + p.stderr.decode("utf-8", errors="replace").strip()
        )
    return [os.fsdecode(raw) for raw in p.stdout.split(b"\0") if raw]


_SYMLINK_MODE = "120000"

#: Why a link has no content: each user creates the file it names, as with a shared
#: `common.auto.tfvars`. Nothing in the repository goes unread.
BROKEN_LINK = "is a symbolic link to a file that is not in the repository"


def _is_symlink_at(repo_dir: str, ref: str, path: str) -> bool:
    """Whether path is a symbolic link at ref, or in the index when ref is empty."""
    if ref:
        listing = _git(repo_dir, "ls-tree", "-z", ref, "--", path).stdout
    else:
        listing = _git(repo_dir, "ls-files", "-s", "-z", "--", path).stdout
    return listing.startswith(_SYMLINK_MODE.encode())


def link_target_inside(path: str, target: str) -> str | None:
    """The repository path a link at path points to, or None when it leaves the repository."""
    if os.path.isabs(target):
        return None
    resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
    if resolved == ".." or resolved.startswith("../") or os.path.isabs(resolved):
        return None
    return resolved


def _read_at(repo_dir: str, ref: str, path: str) -> tuple[bytes | None, str]:
    """A file's content at a ref, following a symbolic link only within the repository.

    Git stores a link as the text of its target, so reading one as a file gave Terraform
    the path instead of the configuration. A link is followed to its target when the target
    stays inside the repository, as Terraform would load it, and refused when it leaves.
    """
    size = _blob_size(repo_dir, ref, path)
    if size is not None and size > MAX_FILE_BYTES:
        return (
            None,
            f"exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MiB per-file scan limit ({size} bytes)",
        )
    content = show_file(repo_dir, ref, path)
    if content is None or not _is_symlink_at(repo_dir, ref, path):
        return content, ""
    target = link_target_inside(path, os.fsdecode(content))
    if target is None:
        return None, "is a symbolic link pointing outside the repository, not followed"
    if _blob_size(repo_dir, ref, target) is None:
        return None, BROKEN_LINK
    followed = show_file(repo_dir, ref, target)
    if followed is None:
        return None, "is a symbolic link whose target could not be read"
    return followed, ""


def head_file(repo_dir: str, ref: str, path: str, base_ref: str | None = None) -> ChangedFile:
    """Read a changed file at a ref (the index when ref is empty), and its base revision when
    base_ref is given. A head revision that cannot be read is recorded, not dropped."""
    head, reason = _read_at(repo_dir, ref, path)
    base = _read_at(repo_dir, base_ref, path)[0] if base_ref is not None else None
    if head is None:
        where = f"revision {ref}" if ref else "the index"
        return ChangedFile(path=path, read_error=reason or f"could not be read from {where}")
    return ChangedFile(path=path, head_content=head, base_content=base)


#: Maximum size of a single Terraform file read into memory (4 MiB).
MAX_FILE_BYTES = 4 * 1024 * 1024
#: Maximum total bytes read across a full-repository walk (64 MiB).
MAX_TOTAL_BYTES = 64 * 1024 * 1024


def read_worktree_file(root: Path, relative: str) -> tuple[bytes | None, str]:
    """Read a file on disk under root, following a symbolic link only when its resolved
    target stays under root and its size fits within MAX_FILE_BYTES."""
    path = root / relative
    if not path.resolve().is_relative_to(root.resolve()):
        return None, "is a symbolic link pointing outside the repository, not followed"
    if path.is_symlink() and not path.exists():
        return None, BROKEN_LINK
    try:
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            return (
                None,
                f"exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MiB per-file scan limit "
                f"({size} bytes)",
            )
        return path.read_bytes(), ""
    except OSError as exc:
        return None, f"could not be read: {exc}"


def remote_url(repo_dir: str, remote: str = "origin") -> str:
    """Return the named remote's URL, or an empty string if unavailable."""
    process = _git(repo_dir, "remote", "get-url", remote)
    if process.returncode != 0:
        return ""
    return process.stdout.decode("utf-8", errors="replace").strip()


def _blob_size(repo_dir: str, ref: str, path: str) -> int | None:
    """Return the byte size of a git object without reading its content, or None if unavailable."""
    p = _git(repo_dir, "cat-file", "-s", f"{ref}:{path}")
    if p.returncode != 0:
        return None
    try:
        return int(p.stdout.strip())
    except ValueError:
        return None


def show_file(repo_dir: str, ref: str, path: str) -> bytes | None:
    """Read a file at a ref, or from the index when ref is empty. Return None on failure
    or when the blob exceeds MAX_FILE_BYTES."""
    size = _blob_size(repo_dir, ref, path)
    if size is not None and size > MAX_FILE_BYTES:
        return None
    p = _git(repo_dir, "show", f"{ref}:{path}")
    if p.returncode != 0:
        return None
    return p.stdout


def _validate_refs(repo_dir: str, base_ref: str, head_ref: str) -> None:
    """Check that both refs are available and explain shallow-clone or missing-base failures."""
    for ref in (base_ref, head_ref):
        p = _git(repo_dir, "rev-parse", "--verify", ref)
        if p.returncode != 0:
            stderr = p.stderr.decode("utf-8", errors="replace").strip()

            # A repository access failure is not a missing-ref problem; preserve the actionable
            # cause.
            if _DUBIOUS_OWNERSHIP in p.stderr:
                raise GitError(
                    "git refused to open the repository: it belongs to another "
                    "user.\n"
                    f"      Repository: {repo_dir}\n\n"
                    "      This is git's ownership guard, not a problem with your "
                    "Terraform\n"
                    "      or your workflow. It normally means the scanner is "
                    "running as a\n"
                    "      different user than the one that checked the code out.\n\n"
                    f"Original error: {stderr}"
                )

            raise GitError(
                f"git ref {ref!r} not found — cannot compute the PR diff.\n"
                f"{_build_ref_hint(repo_dir, ref)}\n"
                f"Original error: {stderr}"
            )


def _build_ref_hint(repo_dir: str, ref: str) -> str:
    # A shallow clone is a common cause of missing CI refs.
    p = _git(repo_dir, "rev-parse", "--is-shallow-repository")
    if p.returncode == 0 and p.stdout.decode().strip() == "true":
        return (
            "hint: the repository is a shallow clone.\n"
            "      Add `fetch-depth: 0` to your actions/checkout step so the base branch "
            "history is available:\n\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          fetch-depth: 0"
        )
    if ref.startswith("origin/"):
        branch = ref[len("origin/") :]
        return (
            f"hint: the remote ref {ref!r} was not fetched.\n"
            "      Make sure your workflow fetches the base branch:\n\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          fetch-depth: 0\n\n"
            "      Or fetch it explicitly:\n\n"
            f"      - run: git fetch origin {branch}"
        )
    return "hint: verify that both --base-ref and --head-ref are valid git refs in the repository."


def _changed_paths_matching(
    repo_dir: str, base_ref: str, head_ref: str, pathspecs: tuple[str, ...], diff_filter: str = "d"
) -> list[str]:
    try:
        # --diff-filter=d leaves out files deleted at head, so every path listed must be
        # readable there. --diff-filter=D lists only those. A renamed file is listed as one
        # deleted and one added: --no-renames keeps a user's diff.renames setting out of it.
        return _git_paths(
            repo_dir,
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            f"--diff-filter={diff_filter}",
            f"{base_ref}...{head_ref}",
            "--",
            *pathspecs,
        )
    except GitError as exc:
        raise GitError(f"git diff failed: {exc}") from exc


def changed_terraform_files(repo_dir: str, base_ref: str, head_ref: str) -> list[ChangedFile]:
    """Collect .tf and .tofu files changed between base_ref and head_ref."""
    _validate_refs(repo_dir, base_ref, head_ref)

    # The paths are those that differ from where the branch left its base, so their previous
    # content is read there too. At base_ref itself, what others merged since would read as
    # changes of this branch, undone.
    branch_point = merge_base(repo_dir, base_ref, head_ref)
    files: list[ChangedFile] = []
    for p in _changed_paths_matching(repo_dir, base_ref, head_ref, CONFIGURATION_PATHSPECS):
        files.append(head_file(repo_dir, head_ref, p, branch_point))
    return files


def changed_terragrunt_files(repo_dir: str, base_ref: str, head_ref: str) -> list[ChangedFile]:
    """Collect terragrunt.hcl files changed between the two refs."""
    _validate_refs(repo_dir, base_ref, head_ref)

    files: list[ChangedFile] = []
    for p in _changed_paths_matching(repo_dir, base_ref, head_ref, ("**/terragrunt.hcl",)):
        files.append(head_file(repo_dir, head_ref, p))
    return files


def repository_root(repo_dir: str) -> Path | None:
    """The top directory of the repository holding repo_dir, or None outside of one."""
    process = _git(repo_dir, "rev-parse", "--show-toplevel")
    text = process.stdout.decode("utf-8", errors="replace").strip()
    return Path(text) if process.returncode == 0 and text else None


def is_commit(repo_dir: str, ref: str) -> bool:
    return _git(repo_dir, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}").returncode == 0


def merge_base(repo_dir: str, base_ref: str, head_ref: str) -> str:
    """The commit `base...head` compares to, or base_ref when the two share no history."""
    lines = _git(repo_dir, "merge-base", base_ref, head_ref).stdout.decode().split()
    return lines[0] if lines else base_ref


def deleted_files(repo_dir: str, ref: str, paths: list[str]) -> list[ChangedFile]:
    """The files a change deletes, with their content at `ref`, the base revision. One whose
    base cannot be read is left out: there is nothing in it to compare."""
    files: list[ChangedFile] = []
    for path in paths:
        base = _read_at(repo_dir, ref, path)[0]
        if base is not None:
            files.append(ChangedFile(path=path, base_content=base, deleted=True))
    return files


def deleted_terraform_files(repo_dir: str, base_ref: str, head_ref: str) -> list[ChangedFile]:
    """Collect the .tf and .tofu files deleted between base_ref and head_ref."""
    paths = _changed_paths_matching(
        repo_dir, base_ref, head_ref, CONFIGURATION_PATHSPECS, diff_filter="D"
    )
    return deleted_files(repo_dir, merge_base(repo_dir, base_ref, head_ref), paths)


def _walk(repo_dir: str, matches: Callable[[Path], bool]) -> list[ChangedFile]:
    """Read every matching file under repo_dir, with identical base and head contents.

    Links to directories are not followed. A link to a file is followed only when its target
    stays inside the repository: a link named x.tf pointing at a file outside would otherwise
    be read, and a parse error quoting its first token would carry it into a pull request
    comment. Such a link, and a file that cannot be read, are recorded as unreadable rather
    than dropped.
    """
    root = Path(repo_dir)
    resolved_root = root.resolve()
    out: list[ChangedFile] = []
    total_bytes = 0
    for directory, subdirectories, names in os.walk(root, followlinks=False):
        subdirectories[:] = sorted(d for d in subdirectories if d not in _SKIP_DIRS)
        for name in sorted(names):
            path = Path(directory) / name
            if not matches(path):
                continue
            relative = str(path.relative_to(root))
            if total_bytes >= MAX_TOTAL_BYTES:
                out.append(
                    ChangedFile(
                        path=relative,
                        read_error=(
                            f"skipped: repository scan reached the "
                            f"{MAX_TOTAL_BYTES // (1024 * 1024)} MiB total read budget"
                        ),
                    )
                )
                continue
            content, reason = read_worktree_file(resolved_root, relative)
            if content is None:
                out.append(ChangedFile(path=relative, read_error=reason))
                continue
            total_bytes += len(content)
            out.append(ChangedFile(path=relative, head_content=content, base_content=content))
    out.sort(key=lambda changed_file: changed_file.path)
    return out


def all_terraform_files(repo_dir: str) -> list[ChangedFile]:
    """Collect every .tf and .tofu file with identical base and head contents to avoid artificial ForceNew
    changes.
    """
    return _walk(repo_dir, lambda p: is_configuration(p.name))


def all_terragrunt_files(repo_dir: str) -> list[ChangedFile]:
    """Collect every terragrunt.hcl file for a full-repository audit."""
    return _without_base(_walk(repo_dir, lambda p: p.name == "terragrunt.hcl"))


def _without_base(files: list[ChangedFile]) -> list[ChangedFile]:
    """Drop the base revision, for file kinds scanned without a comparison."""
    for changed_file in files:
        changed_file.base_content = None
    return files
