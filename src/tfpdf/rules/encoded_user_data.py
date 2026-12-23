"""Credentials inside a startup script written in base64, where no text search finds them."""

from __future__ import annotations

import re

from ..parser import NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .missing_protection import finding
from .predicates import decoded_text

_ARGUMENTS = ("user_data_base64", "user_data", "custom_data")
_CREDENTIAL_RE = re.compile(
    r"(?P<key>-----BEGIN (?:[A-Z]+ )*PRIVATE KEY)|(?P<access>\b(?:AKIA|ASIA)[A-Z0-9]{16}\b)"
)


class CredentialInEncodedUserDataRule:
    """A private key or an AWS access key in a startup script encoded as base64."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            holders: list[Resource | NestedBlock] = [resource, *resource.blocks]
            for holder in holders:
                for name in _ARGUMENTS:
                    attribute = holder.attributes.get(name)
                    found = (
                        _CREDENTIAL_RE.search(decoded_text(attribute.raw_value))
                        if attribute
                        else None
                    )
                    if attribute is None or found is None:
                        continue
                    kind = "a private key" if found.group("key") else "an AWS access key"
                    findings.append(
                        finding(
                            file_input,
                            resource,
                            attribute.range.start.line,
                            "credential_in_encoded_user_data",
                            Category.TUTORIAL_PATTERN,
                            Severity.HIGH,
                            f"{name} on {resource.address()} holds {kind} once decoded — base64 "
                            "hides nothing, and anyone who can read this file, the state or the "
                            "machine's metadata has it; replace the credential and read it from "
                            "Secrets Manager at startup",
                        )
                    )
        return findings


__all__ = ["CredentialInEncodedUserDataRule"]
