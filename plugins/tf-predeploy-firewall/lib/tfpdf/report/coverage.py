"""Say which resources a scan could not check against a provider schema.

The unknown-argument and ForceNew checks need the provider schema of a resource type. The
embedded packs describe the most-used types only, so a scan without a license key meets types
it cannot check that way. Saying nothing would let "no findings" read as "checked and clean".
Every report format says it plainly, as information: it never changes the verdict and is never
written as a warning.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

#: Where a reader without a license key can try the full provider schemas.
TRIAL_URL = "https://tfpredeployfirewall.com/#pricing"

#: The "information" emoji, written as escapes because it looks like a letter i in source.
INFORMATION_EMOJI = "\u2139\ufe0f"

#: Identifier of the informational entry in SARIF notifications and Code Quality issues.
UNCHECKED_RESOURCES_ID = "unchecked_resources"

#: How many type names a one-line summary shows before "and N more".
_TYPES_SHOWN_INLINE = 5


@dataclass(frozen=True, slots=True)
class UncheckedResources:
    """Resources the scan saw whose type no loaded schema pack describes."""

    #: resource type -> how many resources of that type the scan saw
    resources_by_type: dict[str, int] = field(default_factory=dict)
    #: True when a license key loaded the extended packs, so the gap is not the free tier's
    licensed: bool = False
    #: (file, line) of the first unchecked resource, for formats that need a location
    first_location: tuple[str, int] | None = None

    @property
    def resource_count(self) -> int:
        return sum(self.resources_by_type.values())

    @property
    def type_count(self) -> int:
        return len(self.resources_by_type)

    def types_by_count(self) -> list[tuple[str, int]]:
        """Return the types with the most resources first, then by name."""
        return sorted(self.resources_by_type.items(), key=lambda item: (-item[1], item[0]))

    def where_the_gap_comes_from(self) -> str:
        if self.licensed:
            return "their types are not in the loaded schema packs"
        return "their types are outside the free schema pack"

    def counted(self) -> str:
        """Return "N resource(s) (M type(s))"."""
        return f"{self.resource_count} resource(s) ({self.type_count} type(s))"

    def plain_summary(self) -> str:
        """Return the one-sentence summary shared by the plain-text formats."""
        names = [resource_type for resource_type, _ in self.types_by_count()]
        shown = ", ".join(names[:_TYPES_SHOWN_INLINE])
        if len(names) > _TYPES_SHOWN_INLINE:
            shown += f" and {len(names) - _TYPES_SHOWN_INLINE} more"
        text = (
            f"{self.counted()} not checked for unknown arguments or ForceNew: "
            f"{self.where_the_gap_comes_from()} ({shown}). This is information, not a finding."
        )
        if not self.licensed:
            text += f" Full provider schemas: {TRIAL_URL}"
        return text


def _has_any(unchecked: UncheckedResources | None) -> bool:
    return unchecked is not None and bool(unchecked.resources_by_type)


def render_unchecked_markdown(
    unchecked: UncheckedResources | None, max_types: int | None = None
) -> str:
    """Return the informational section for the pull request comment, or "" when every
    resource was checked."""
    if unchecked is None or not _has_any(unchecked):
        return ""
    lines = [
        "\n---\n\n",
        f"{INFORMATION_EMOJI} **{unchecked.counted()} not checked against a provider schema**: "
        f"{unchecked.where_the_gap_comes_from()}. Unknown arguments and ForceNew replacements "
        "were not checked on them; credentials, open CIDRs and custom rules were. This does "
        "not change the result above.\n\n",
        "<details><summary>Types not checked</summary>\n\n",
    ]
    types = unchecked.types_by_count()
    for resource_type, count in types[:max_types]:
        lines.append(f"- `{resource_type}` ({count})\n")
    if max_types is not None and len(types) > max_types:
        lines.append(f"- and {len(types) - max_types} more types\n")
    lines.append("\n</details>\n")
    if not unchecked.licensed:
        lines.append(
            f"\nTo check every resource type: [try the full provider schemas]({TRIAL_URL}).\n"
        )
    return "".join(lines)


def render_unchecked_terminal(unchecked: UncheckedResources | None) -> str:
    """Return the one-paragraph terminal summary, or "" when every resource was checked."""
    if unchecked is None or not _has_any(unchecked):
        return ""
    return "Note: " + unchecked.plain_summary()


def unchecked_sarif_invocation(unchecked: UncheckedResources | None) -> dict[str, Any] | None:
    """Return a SARIF `invocation` carrying the summary as a tool notification of level
    "note", or None when every resource was checked.

    A notification describes the run, not the code, so it never becomes a code scanning alert.
    """
    if unchecked is None or not _has_any(unchecked):
        return None
    notification: dict[str, Any] = {
        "descriptor": {"id": UNCHECKED_RESOURCES_ID},
        "level": "note",
        "message": {"text": unchecked.plain_summary()},
        "properties": {"resourcesByType": dict(unchecked.types_by_count())},
    }
    if unchecked.first_location is not None:
        path, line = unchecked.first_location
        notification["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line},
                }
            }
        ]
    return {"executionSuccessful": True, "toolExecutionNotifications": [notification]}


def unchecked_code_quality_issue(unchecked: UncheckedResources | None) -> dict[str, Any] | None:
    """Return one Code Quality issue of severity "info", or None when every resource was
    checked or no location is known.

    Code Quality has no place for a run-level message, so the summary is one issue at the first
    unchecked resource. Its fingerprint leaves out the counts and the location: the same gap
    across two commits stays one issue in the merge request widget instead of reading as
    resolved and new.
    """
    if unchecked is None or not _has_any(unchecked) or unchecked.first_location is None:
        return None
    path, line = unchecked.first_location
    return {
        "description": unchecked.plain_summary(),
        "check_name": UNCHECKED_RESOURCES_ID,
        "fingerprint": hashlib.sha256(UNCHECKED_RESOURCES_ID.encode()).hexdigest(),
        "severity": "info",
        "location": {"path": path, "lines": {"begin": line}},
    }
