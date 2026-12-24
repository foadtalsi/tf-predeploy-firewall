"""Which files hold a Terraform or OpenTofu configuration.

OpenTofu reads `.tofu` files beside `.tf` ones, in the same language. When a directory holds both
`main.tf` and `main.tofu`, OpenTofu reads only the second.
"""

from __future__ import annotations

from typing import TypeVar

JSON_CONFIGURATION_SUFFIXES = (".tf.json", ".tofu.json")
CONFIGURATION_SUFFIXES = (".tf", ".tofu", *JSON_CONFIGURATION_SUFFIXES)

#: The same files as Git path patterns.
CONFIGURATION_PATHSPECS = tuple(f"*{suffix}" for suffix in CONFIGURATION_SUFFIXES)

Content = TypeVar("Content")


def is_configuration(path: str) -> bool:
    """Whether a path names a configuration file, written in HCL or in JSON."""
    return path.endswith(CONFIGURATION_SUFFIXES)


def is_json_configuration(path: str) -> bool:
    """Whether a path names a configuration file written in JSON."""
    return path.endswith(JSON_CONFIGURATION_SUFFIXES)


def without_replaced_files(files: dict[str, Content]) -> dict[str, Content]:
    """The files read together: a `.tf` file is left out when a `.tofu` file of the same name
    replaces it, or everything declared in both would look declared twice."""
    return {path: content for path, content in files.items() if _replacement_of(path) not in files}


def _replacement_of(path: str) -> str:
    """The OpenTofu file that would replace this one, or "" when none can."""
    for suffix, replacement in ((".tf", ".tofu"), (".tf.json", ".tofu.json")):
        if path.endswith(suffix):
            return path.removesuffix(suffix) + replacement
    return ""
