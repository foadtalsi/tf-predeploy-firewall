"""The IAM actions AWS publishes, read from the text files beside this one.

`tools/update_iam_actions.py` writes the files.
"""

from __future__ import annotations

import functools
from importlib import resources

#: The day the list was downloaded. A service launched later is not in it.
LIST_DATE = "2026-12-23"


@functools.lru_cache(maxsize=1)
def actions_by_service() -> dict[str, list[str]]:
    """Service prefix, such as "s3" -> the names of its actions."""
    services: dict[str, list[str]] = {}
    for file in resources.files(__package__).iterdir():
        if not file.name.endswith(".txt"):
            continue
        for line in file.read_text(encoding="utf-8").splitlines():
            service, _, names = line.partition(":")
            services[service] = names.split()
    # Named by the API Gateway developer guide, and left out of the published list.
    services["apigateway"] += ["HEAD", "OPTIONS"]
    return services


__all__ = ["LIST_DATE", "actions_by_service"]
