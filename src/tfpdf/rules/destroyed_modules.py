"""Report the stateful resources a change destroys by touching the `module` block that holds them.

Removing `module "db"`, renaming it, or pointing it at another directory destroys what the module
created, although no resource block changed. The comparison of one directory with itself cannot
see that: the module's own files are the same before and after.
"""

from __future__ import annotations

import posixpath
from collections.abc import Set
from typing import Protocol

from ..parser import Kind, Resource
from ..report.finding import Finding
from ..schema import KnowledgeBase
from .destroyed import DirectoryRevision, destruction_finding, lost_instances, settled_addresses

#: Modules calling modules are followed this deep.
_MAX_DEPTH = 5

#: Registry modules whose purpose is to hold data, by the name in their source address:
#: `terraform-aws-modules/rds/aws`. Their resources are not in the repository, but removing one
#: of these is known to destroy data.
_REGISTRY_MODULES_HOLDING_DATA = {
    "alloy-db": "a database cluster",
    "aurora": "a database cluster",
    "bigquery": "BigQuery datasets",
    "cloud-storage": "storage buckets",
    "documentdb-cluster": "a database cluster",
    "dynamodb": "a DynamoDB table",
    "dynamodb-table": "a DynamoDB table",
    "efs": "a file system",
    "elasticache": "a cache cluster",
    "kms": "encryption keys",
    "kms-key": "an encryption key",
    "memorystore": "a cache cluster",
    "msk-kafka-cluster": "a Kafka cluster",
    "opensearch": "a search domain",
    "rds": "a database",
    "rds-aurora": "a database cluster",
    "rds-cluster": "a database cluster",
    "redshift": "a data warehouse",
    "s3-bucket": "a bucket",
    "secrets-manager": "secrets",
    "sql-db": "a database",
}


class Revisions(Protocol):
    """One revision of the repository, read directory by directory."""

    def directory_revision(self, directory: str) -> DirectoryRevision: ...


def destroyed_through_modules(
    directory: str,
    base: Revisions,
    head: Revisions,
    knowledge_base: KnowledgeBase,
    created_elsewhere: frozenset[str],
) -> tuple[list[Finding], set[str]]:
    """Compare the `module` blocks of a directory before and after the change. Also return the
    local module directories whose resources these findings account for."""
    base_revision = base.directory_revision(directory)
    head_revision = head.directory_revision(directory)
    head_by_address = head_revision.by_address()
    base_addresses = base_revision.by_address().keys()
    settled = settled_addresses(head_revision.sources)

    findings: list[Finding] = []
    accounted_for: set[str] = set()
    #: The new modules already matched with one that is gone: each renames a single one.
    claimed: set[str] = set()
    for address, old in base_revision.by_address().items():
        if old.kind is not Kind.MODULE or old.instance_keys == () or address in settled:
            continue
        held = [
            resource_address
            for resource_address in _stateful_addresses(old, base, knowledge_base)
            if resource_address not in settled
        ]
        described = _described(held) or _data_of_registry_module(old)
        if not described:
            continue
        new = head_by_address.get(address)
        if new is None:
            if address in created_elsewhere:
                continue
            findings.append(_removal(old, described, base_addresses, head_revision, claimed))
            accounted_for.add(_local_directory(old))
            continue
        message = lost_instances(old, new)
        if message:
            findings.append(
                destruction_finding(
                    new.file, new.def_range.start.line, old, f"{message}. It holds {described}"
                )
            )
        elif _local_directory(old) and _local_directory(new):
            remaining = set(_stateful_addresses(new, head, knowledge_base))
            missing = [
                resource_address
                for resource_address in held
                if resource_address not in remaining
                and resource_address.removeprefix(f"{address}.")
                not in settled_addresses(head.directory_revision(_local_directory(new)).sources)
            ]
            if missing and _local_directory(old) != _local_directory(new):
                findings.append(
                    destruction_finding(
                        new.file,
                        new.def_range.start.line,
                        old,
                        f"{address} now calls {_source(new)}, which does not declare "
                        f"{_described(missing)} — the next apply destroys what that address holds",
                    )
                )
    return findings, accounted_for - {""}


def _removal(
    old: Resource,
    described: str,
    base_addresses: Set[str],
    head: DirectoryRevision,
    claimed: set[str],
) -> Finding:
    address = old.address()
    renamed = next(
        (
            candidate
            for candidate in head.resources
            if candidate.kind is Kind.MODULE
            and candidate.address() not in base_addresses
            and candidate.address() not in claimed
            and _source(candidate) == _source(old) != ""
        ),
        None,
    )
    if renamed is not None:
        claimed.add(renamed.address())
        finding = destruction_finding(
            renamed.file,
            renamed.def_range.start.line,
            old,
            f"{address} looks renamed to {renamed.address()} without a moved block — Terraform "
            f"will destroy {described} with its data, then create an empty copy",
        )
        finding.suggestion = f"moved {{\n  from = {address}\n  to   = {renamed.address()}\n}}"
        return finding

    remaining_lines = head.sources.get(old.file, b"").count(b"\n") + 1
    finding = destruction_finding(
        old.file,
        min(old.def_range.start.line, remaining_lines),
        old,
        f"{address} is no longer in the configuration — the next apply destroys {described} with "
        "its data. If it should live on outside Terraform, or its removal is intended, say so "
        "with a removed block",
    )
    finding.suggestion = (
        f"removed {{\n  from = {address}\n  lifecycle {{\n    destroy = false\n  }}\n}}"
    )
    return finding


def _source(module: Resource) -> str:
    source = module.attributes.get("source")
    return source.raw_value if source is not None and source.is_literal else ""


def _local_directory(module: Resource) -> str:
    """The repository directory a `module` block calls, or "" when it is not in the repository."""
    source = _source(module)
    if not source.startswith(("./", "../")):
        return ""
    directory = posixpath.normpath(posixpath.join(posixpath.dirname(module.file), source))
    return "" if directory.startswith("..") else directory


def _data_of_registry_module(module: Resource) -> str:
    """What a registry module is known to hold, or "" for any other source."""
    source = _source(module)
    parts = source.partition("//")[0].split("/")
    if source.startswith((".", "/")) or len(parts) not in (3, 4) or "::" in source:
        return ""
    return _REGISTRY_MODULES_HOLDING_DATA.get(parts[-2], "")


def _stateful_addresses(
    module: Resource, revisions: Revisions, knowledge_base: KnowledgeBase, depth: int = 0
) -> list[str]:
    """The addresses of the stateful resources a local module declares, itself or through the
    modules it calls: `module.db.aws_db_instance.main`."""
    directory = _local_directory(module)
    if not directory or depth >= _MAX_DEPTH:
        return []
    addresses: list[str] = []
    for resource in revisions.directory_revision(directory).resources:
        if resource.kind is Kind.RESOURCE and knowledge_base.is_critical(resource.type):
            addresses.append(f"{module.address()}.{resource.address()}")
        elif resource.kind is Kind.MODULE:
            addresses.extend(
                f"{module.address()}.{inner}"
                for inner in _stateful_addresses(resource, revisions, knowledge_base, depth + 1)
            )
    return addresses


def _described(addresses: list[str]) -> str:
    if not addresses:
        return ""
    shown = ", ".join(addresses[:3])
    return shown + (f" and {len(addresses) - 3} more" if len(addresses) > 3 else "")
