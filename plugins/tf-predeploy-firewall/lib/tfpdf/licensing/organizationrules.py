"""The rules an administrator sets in the dashboard for every repository of the organization."""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .._httpjson import request_raw
from .rulepacks import cache_root

#: What an exception can lift besides a category.
BLOCK_THRESHOLD = "block_threshold"

_SEVERITIES = ("low", "medium", "high", "critical")

_TIMEOUT = 10.0


class OrganizationRulesError(RuntimeError):
    """The organization's rules could not be read."""


@dataclass(frozen=True, slots=True)
class RuleException:
    """One rule that does not apply to this repository until a date."""

    #: A category, or BLOCK_THRESHOLD.
    rule: str
    reason: str
    expires_at: dt.datetime


@dataclass(frozen=True, slots=True)
class OrganizationRules:
    """The least strict settings a repository of the organization may have."""

    #: The repository blocks at this severity or lower, never higher.
    block_threshold: str
    #: Categories a repository cannot turn off.
    locked_categories: tuple[str, ...] = ()
    exceptions: tuple[RuleException, ...] = ()

    def exceptions_in_force(self, now: dt.datetime) -> list[RuleException]:
        return [exception for exception in self.exceptions if exception.expires_at > now]


def fetch_organization_rules(
    api_base: str, api_key: str, repo_full_name: str
) -> tuple[OrganizationRules | None, str]:
    """Return the organization's rules, or None when it has none, and a warning or "".

    When the service cannot be reached, the last rules read on this machine are used. Raise
    OrganizationRulesError when there are none, or when the service refuses the key.
    """
    cache_file = _cache_file(api_base, api_key, repo_full_name)
    url = f"{api_base}/v1/organization-rules?repo={quote(repo_full_name, safe='')}"
    try:
        response = request_raw("GET", url, {"Authorization": "Bearer " + api_key}, timeout=_TIMEOUT)
        if response.status in (401, 403):
            raise OrganizationRulesError("invalid or revoked API key")
        if response.status == 404:
            # A self-hosted service older than this feature.
            return None, ""
        if response.status != 200:
            raise RuntimeError(f"the service returned {response.status}")
        organization_rules = parse_organization_rules(response.body)
    except OrganizationRulesError:
        raise
    except Exception as error:
        if cache_file is None or not cache_file.is_file():
            raise OrganizationRulesError(str(error)) from error
        try:
            cached = parse_organization_rules(cache_file.read_bytes())
        except (OSError, ValueError) as cache_error:
            raise OrganizationRulesError(str(error)) from cache_error
        return cached, f"the organization rules could not be read ({error}): using the last ones"

    if cache_file is not None:
        # A cache that cannot be written only matters the day the service is unreachable.
        with contextlib.suppress(OSError):
            _write(cache_file, response.body)
    return organization_rules, ""


def parse_organization_rules(content: bytes) -> OrganizationRules | None:
    """Read the service's answer. Raise ValueError when it is not what this scanner expects."""
    document = json.loads(content)
    if not isinstance(document, dict) or not isinstance(document.get("enabled"), bool):
        raise ValueError("the organization rules are not in the expected format")
    if not document["enabled"]:
        return None
    threshold = document.get("block_threshold")
    categories = document.get("locked_categories")
    exceptions = document.get("exceptions")
    if (
        threshold not in _SEVERITIES
        or not isinstance(categories, list)
        or not all(isinstance(category, str) for category in categories)
        or not isinstance(exceptions, list)
    ):
        raise ValueError("the organization rules are not in the expected format")
    return OrganizationRules(
        block_threshold=threshold,
        locked_categories=tuple(categories),
        exceptions=tuple(_exception(raw) for raw in exceptions),
    )


def _exception(raw: Any) -> RuleException:
    if not isinstance(raw, dict):
        raise ValueError("an exception to the organization rules is not an object")
    expires_at = dt.datetime.fromisoformat(str(raw.get("expires_at", "")).replace("Z", "+00:00"))
    if expires_at.tzinfo is None:
        raise ValueError("an exception to the organization rules has no time zone")
    return RuleException(
        rule=str(raw.get("rule", "")), reason=str(raw.get("reason", "")), expires_at=expires_at
    )


def _cache_file(api_base: str, api_key: str, repo_full_name: str) -> Path | None:
    """Where the last answer is kept. The name is a hash, so the key is never written to disk and
    two organizations on one machine do not share a file."""
    try:
        directory = cache_root() / "organization-rules"
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    identity = "\n".join((api_base, api_key, repo_full_name))
    return directory / (hashlib.sha256(identity.encode()).hexdigest()[:32] + ".json")


def _write(path: Path, content: bytes) -> None:
    """Replace the file in one step: another scan may be reading it."""
    descriptor, temporary_name = tempfile.mkstemp(prefix="rules-", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as temporary_file:
            temporary_file.write(content)
        temporary.replace(path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise
