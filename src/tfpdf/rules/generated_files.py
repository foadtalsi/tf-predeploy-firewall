"""Terraform that another tool writes before Terraform runs, so that what it declares is missing from
the folder in the repository: the `generate` block of Terragrunt adds a file to each folder it runs
in, and a template of a project, `main.tf.jinja`, becomes `main.tf`."""

from __future__ import annotations

import os
import re
from pathlib import Path

_SKIPPED_FOLDERS = frozenset({".git", ".terraform", ".terragrunt-cache", "node_modules"})
_MAX_FILE_BYTES = 1024 * 1024
_GENERATE_RE = re.compile(r'^\s*generate\s+"[^"]+"\s*\{', re.MULTILINE)
_FILE_READ_RE = re.compile(r'\b(?:file|templatefile)\(\s*"([^"]+\.(?:tf|tpl|tftpl|tmpl))"')


def generated_texts(repo_dir: str, folder: str) -> list[str] | None:
    """The text of the templates of a folder, of the files Terragrunt adds, and of the configuration
    that adds them. None when Terragrunt adds a file that cannot be found."""
    root = Path(repo_dir).resolve()
    texts = [_text_of(root, template) or "" for template in (root / folder).glob("*.tf.*")]
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = [name for name in subdirectories if name not in _SKIPPED_FOLDERS]
        for name in names:
            if not name.endswith(".hcl") or name == ".terraform.lock.hcl":
                continue
            configuration = _text_of(root, Path(directory) / name) or ""
            if not _GENERATE_RE.search(configuration):
                continue
            texts.append(configuration)
            for written in _FILE_READ_RE.findall(configuration):
                # "${get_terragrunt_dir()}/variables.tf" is read from the same folder.
                read = _text_of(root, Path(directory) / written.rpartition("}")[2].lstrip("/"))
                if read is None:
                    return None
                texts.append(read)
    return texts


def _text_of(root: Path, path: Path) -> str | None:
    resolved = path.resolve()
    if (
        not resolved.is_relative_to(root)
        or not resolved.is_file()
        or resolved.stat().st_size > _MAX_FILE_BYTES
    ):
        return None
    return resolved.read_text(encoding="utf-8", errors="replace")


def declares(text: str, address: str) -> bool:
    """Whether a text declares "var.env", "local.name", "module.network" or "aws_vpc.main"."""
    kind, _, name = address.rpartition(".")
    escaped = re.escape(name)
    if kind == "local":
        return re.search(rf"^\s*{escaped}\s*=", text, re.MULTILINE) is not None
    label = {"var": "variable", "module": "module"}.get(kind)
    if label is not None:
        return re.search(rf'\b{label}\s+"{escaped}"', text) is not None
    resource_type = re.escape(kind.rpartition(".")[2])
    return re.search(rf'"{resource_type}"\s+"{escaped}"', text) is not None


__all__ = ["declares", "generated_texts"]
