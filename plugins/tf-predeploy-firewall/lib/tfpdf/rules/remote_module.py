"""Unsafe settings passed to a module whose files are not in the repository.

A module kept in the repository is read with the values its callers pass, so its resources are
judged directly. A registry or Git module cannot be: only the arguments of the `module` block are
visible. The arguments judged here keep, in the widely used modules, the name and the meaning of
the provider argument they set.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .context import WEB_PORTS
from .declarative import contains_value
from .missing_protection import json_statements


@dataclass(frozen=True, slots=True)
class _UnsafeArgument:
    unsafe_value: str
    consequence: str
    #: Judged only when the module's source contains this text; empty for any module.
    source_contains: str = ""


_PUBLIC = {
    "publicly_accessible": _UnsafeArgument(
        "true", "the data store gets a public address, with only its security group in front"
    ),
    "block_public_acls": _UnsafeArgument(
        "false", "an ACL can then make the bucket public", source_contains="s3"
    ),
    "block_public_policy": _UnsafeArgument(
        "false", "a policy can then make the bucket public", source_contains="s3"
    ),
    "ignore_public_acls": _UnsafeArgument(
        "false", "public ACLs on the bucket then take effect", source_contains="s3"
    ),
    "restrict_public_buckets": _UnsafeArgument(
        "false", "a public policy then admits every AWS account", source_contains="s3"
    ),
}

_DATA_LOSS = {
    "skip_final_snapshot": _UnsafeArgument(
        "true", "destroying the database keeps nothing to restore from"
    ),
    "backup_retention_period": _UnsafeArgument(
        "0", "automated backups are off, so there is no point-in-time recovery"
    ),
    "force_destroy": _UnsafeArgument(
        "true", "a destroy deletes every object in the bucket", source_contains="s3"
    ),
}

#: Arguments holding a list of ingress rules, each an object with its ports and its sources.
_INGRESS_RULE_LISTS = {
    "ingress_with_cidr_blocks": "0.0.0.0/0",
    "ingress_with_ipv6_cidr_blocks": "::/0",
}
_RULE_SOURCES = ("cidr_blocks", "ipv6_cidr_blocks")
#: Named rules of terraform-aws-modules/security-group that serve the web or only answer pings.
_WEB_RULE_PREFIXES = ("http-", "https-", "all-icmp")


def _remote_source(resource: Resource) -> str:
    """The source of a module kept outside the repository, or "" for anything else."""
    source = resource.attributes.get("source")
    if resource.kind is not Kind.MODULE or source is None or not source.is_literal:
        return ""
    return "" if source.raw_value.startswith((".", "/")) else source.raw_value


def _known(block: NestedBlock, name: str) -> str:
    attribute = block.attributes.get(name)
    return attribute.raw_value if attribute is not None and attribute.is_literal else ""


def _opens_more_than_the_web(rule: NestedBlock) -> bool:
    """Whether an ingress rule is known to open something else than a web port."""
    name = _known(rule, "rule")
    if name:
        return not name.startswith(_WEB_RULE_PREFIXES)
    if _known(rule, "protocol") in ("icmp", "icmpv6", "1", "58"):
        return False
    first, last = _known(rule, "from_port"), _known(rule, "to_port")
    if not first.lstrip("-").isdigit() or not last.lstrip("-").isdigit():
        return False
    return not (first == last and int(first) in WEB_PORTS)


def _finding(
    file_input: FileInput,
    resource: Resource,
    attribute: Attribute,
    rule_name: str,
    category: Category,
    severity: Severity,
    message: str,
) -> Finding:
    return Finding(
        file=file_input.path,
        line=attribute.range.start.line,
        category=category,
        rule_name=rule_name,
        severity=severity,
        resource=resource.address(),
        message=message,
    )


class RemoteModuleMadePublicRule:
    """A setting that puts what a registry or Git module creates on the internet."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings = _judge(
            file_input,
            _PUBLIC,
            "remote_module_made_public",
            Category.PUBLIC_EXPOSURE,
            Severity.HIGH,
        )
        for resource in file_input.head_resources:
            if not _remote_source(resource):
                continue
            policy = _policy_open_to_everyone(resource)
            if policy is not None:
                findings.append(
                    _finding(
                        file_input,
                        resource,
                        policy,
                        "remote_module_made_public",
                        Category.PUBLIC_EXPOSURE,
                        Severity.HIGH,
                        f"{policy.name} on {resource.address()} allows every principal and has no "
                        "condition, so anyone with an AWS account can use what it covers",
                    )
                )
            for name, everyone in _INGRESS_RULE_LISTS.items():
                attribute = resource.attributes.get(name)
                for rule in attribute.objects if attribute is not None else []:
                    source = next(
                        (
                            rule.attributes[source_name]
                            for source_name in _RULE_SOURCES
                            if source_name in rule.attributes
                            and contains_value(rule.attributes[source_name], everyone)
                        ),
                        None,
                    )
                    if source is None or not _opens_more_than_the_web(rule):
                        continue
                    ports = _known(rule, "rule") or (
                        f"ports {_known(rule, 'from_port')} to {_known(rule, 'to_port')}"
                    )
                    findings.append(
                        _finding(
                            file_input,
                            resource,
                            source,
                            "remote_module_made_public",
                            Category.PUBLIC_EXPOSURE,
                            Severity.HIGH,
                            f"{name} on {resource.address()} opens {ports} to {everyone}, the "
                            "whole internet",
                        )
                    )
        return findings


class RemoteModuleDataLossRule:
    """A setting that leaves the data of a registry or Git module without a way back."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return _judge(
            file_input,
            _DATA_LOSS,
            "remote_module_data_loss",
            Category.MISSING_LIFECYCLE,
            Severity.MEDIUM,
        )


#: Arguments holding the resource policy a module attaches, as text or as a map of statements.
_POLICY_TEXTS = ("policy", "bucket_policy", "topic_policy", "queue_policy", "repository_policy")
_POLICY_STATEMENTS = ("topic_policy_statements", "queue_policy_statements")


def _policy_open_to_everyone(resource: Resource) -> Attribute | None:
    """The argument whose policy allows every principal without a condition."""
    for name in _POLICY_TEXTS:
        attribute = resource.attributes.get(name)
        for statement in json_statements(attribute.raw_value) if attribute is not None else []:
            principal = statement.get("Principal")
            if isinstance(principal, dict):
                principal = principal.get("AWS")
            if (
                statement.get("Effect") == "Allow"
                and "Condition" not in statement
                and principal in ("*", ["*"])
            ):
                return attribute
    for name in _POLICY_STATEMENTS:
        attribute = resource.attributes.get(name)
        for holder in attribute.objects if attribute is not None else []:
            for block in holder.walk():
                for statement_block in [block, *_objects(block)]:
                    if (
                        _known(statement_block, "effect") != "Deny"
                        and not {"condition", "conditions"} & statement_block.attributes.keys()
                        and any(
                            _known(principal_block, "type") in ("AWS", "*")
                            and "identifiers" in principal_block.attributes
                            and contains_value(principal_block.attributes["identifiers"], "*")
                            for principal_block in _objects(statement_block, "principals")
                        )
                    ):
                        return attribute
    return None


def _objects(block: NestedBlock, name: str = "") -> list[NestedBlock]:
    """The objects held by this argument of a block, or by any of its arguments."""
    return [
        held
        for attribute in block.attributes.values()
        if name in ("", attribute.name)
        for held in attribute.objects
    ]


def _judge(
    file_input: FileInput,
    arguments: dict[str, _UnsafeArgument],
    rule_name: str,
    category: Category,
    severity: Severity,
) -> list[Finding]:
    findings: list[Finding] = []
    for resource in file_input.head_resources:
        source = _remote_source(resource)
        if not source:
            continue
        for name, unsafe in arguments.items():
            attribute = resource.attributes.get(name)
            if (
                attribute is None
                or not attribute.is_literal
                or attribute.raw_value != unsafe.unsafe_value
                or unsafe.source_contains not in source
            ):
                continue
            findings.append(
                _finding(
                    file_input,
                    resource,
                    attribute,
                    rule_name,
                    category,
                    severity,
                    f"{name} = {unsafe.unsafe_value} on {resource.address()}: "
                    f"{unsafe.consequence}. The module is outside the repository, so what it "
                    "does with the value was not checked",
                )
            )
    return findings
