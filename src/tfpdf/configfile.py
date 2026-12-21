"""Which files hold a Terraform or OpenTofu configuration.

OpenTofu reads `.tofu` files beside `.tf` ones, in the same language. When a directory holds both
`main.tf` and `main.tofu`, OpenTofu reads only the second.
"""

from __future__ import annotations

from typing import TypeVar

CONFIGURATION_SUFFIXES = (".tf", ".tofu")
JSON_CONFIGURATION_SUFFIXES = (".tf.json", ".tofu.json")

#: The same files as Git path patterns.
CONFIGURATION_PATHSPECS = ("*.tf", "*.tofu")
JSON_CONFIGURATION_PATHSPECS = ("*.tf.json", "*.tofu.json")

Content = TypeVar("Content")


def is_configuration(path: str) -> bool:
    """Whether a path names a configuration file written in HCL."""
    return path.endswith(CONFIGURATION_SUFFIXES)


def is_json_configuration(path: str) -> bool:
    """Whether a path names a configuration file written in JSON."""
    return path.endswith(JSON_CONFIGURATION_SUFFIXES)


def without_replaced_files(files: dict[str, Content]) -> dict[str, Content]:
    """The files read together: a `.tf` file is left out when a `.tofu` file of the same name
    replaces it, or everything declared in both would look declared twice."""
    return {
        path: content
        for path, content in files.items()
        if not (path.endswith(".tf") and f"{path.removesuffix('.tf')}.tofu" in files)
    }
