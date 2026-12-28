"""S3 buckets and the resources that set them."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..parser import NestedBlock, Resource
from .apply_checks import Holder, Problem, has, line_of
from .apply_documents import encoded_documents
from .links import LinkCheck, Links
from .missing_protection import value, values
from .refused_wiring import child_blocks


def _replicated_without_versions(links: Links, replication: Resource) -> Iterator[Problem]:
    holders: list[Holder] = [replication, *child_blocks(replication, "rule", "destination")]
    for holder in holders:
        bucket = links.target(replication, holder, "bucket", "aws_s3_bucket")
        if bucket is None or has(bucket, "versioning") or links.is_given_to_a_module(bucket):
            continue
        if not links.settings_of(bucket, "bucket", "aws_s3_bucket_versioning"):
            yield (
                line_of(holder, "bucket"),
                f"{bucket.address()} keeps no versions: add an aws_s3_bucket_versioning",
            )


def _statements(policy: Resource) -> list[NestedBlock]:
    return [
        statement
        for document in encoded_documents(policy, "policy")
        if "Statement" in document.attributes
        for statement in document.attributes["Statement"].objects
    ]


def _is_for_everyone(statement: NestedBlock) -> bool:
    principal = statement.attributes.get("Principal")
    if principal is None or value(statement, "Effect") != "Allow":
        return False
    if "Condition" in statement.attributes or statement.partial:
        return False
    accounts = [values(holder.attributes.get("AWS")) for holder in principal.objects]
    return values(principal) == ["*"] or ["*"] in accounts


def _bucket_policy(links: Links, policy: Resource) -> Iterator[Problem]:
    bucket = links.target(policy, policy, "bucket", "aws_s3_bucket")
    if bucket is None:
        return
    for statement in _statements(policy):
        named = set(
            re.findall(r"\baws_s3_bucket\.([\w-]+)", links.text(policy, statement, "Resource"))
        )
        if len(named) == 1 and bucket.name not in named:
            yield (
                line_of(statement, "Resource"),
                f"the policy of {bucket.address()} names aws_s3_bucket.{named.pop()}",
            )
    for block in links.managed("aws_s3_bucket_public_access_block"):
        blocked = links.target(block, block, "bucket", "aws_s3_bucket")
        if blocked is None or blocked.name != bucket.name:
            continue
        if value(block, "block_public_policy") != "true":
            continue
        for statement in _statements(policy):
            if _is_for_everyone(statement):
                yield (
                    line_of(statement, "Principal"),
                    f"{block.address()} refuses a policy open to everyone",
                )


def _locked_without_versions(links: Links, lock: Resource) -> Iterator[Problem]:
    bucket = links.target(lock, lock, "bucket", "aws_s3_bucket")
    if bucket is None or has(bucket, "versioning", "object_lock_enabled"):
        return
    if links.is_given_to_a_module(bucket):
        return
    if not links.settings_of(bucket, "bucket", "aws_s3_bucket_versioning"):
        yield (
            line_of(lock, "bucket"),
            f"{bucket.address()} keeps no versions: set object_lock_enabled = true on it, or add "
            "an aws_s3_bucket_versioning",
        )


# --- public access --------------------------------------------------------


def _public_policy(links: Links, policy: Resource) -> bool:
    document = links.target(policy, policy, "policy", "aws_iam_policy_document")
    return any(
        statement.allows
        and not statement.condition_keys
        and any(who in (("AWS", "*"), ("*", "*")) for who in statement.principals)
        for statement in links.graph.statements(document or policy)
    )


def _still_blocked(links: Links, resource: Resource) -> Iterator[Problem]:
    """https://aws.amazon.com/blogs/aws/heads-up-amazon-s3-security-changes-are-coming-in-april-of-2023/"""
    bucket = links.target(resource, resource, "bucket", "aws_s3_bucket")
    if bucket is None or links.is_given_to_a_module(bucket):
        return
    if resource.type == "aws_s3_bucket_acl":
        argument, setting = "acl", "block_public_acls"
        is_public = (value(resource, "acl") or "").startswith("public-")
    else:
        argument, setting = "policy", "block_public_policy"
        is_public = _public_policy(links, resource)
    if not is_public:
        return
    blocks = links.settings_of(bucket, "bucket", "aws_s3_bucket_public_access_block")
    if not blocks:
        yield (
            line_of(resource, argument),
            f"a new bucket refuses public access until an aws_s3_bucket_public_access_block sets "
            f"{setting} = false",
        )
    elif value(blocks[0], setting) == "true" and resource.type == "aws_s3_bucket_acl":
        yield line_of(resource, argument), f"{blocks[0].address()} has {setting} = true"
    elif not links.waits_for(resource, "aws_s3_bucket_public_access_block"):
        yield (
            line_of(resource, argument),
            f"a new bucket refuses public access until {blocks[0].address()} is applied: name it "
            "in depends_on",
        )


BUCKET_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    "aws_s3_bucket_acl": (_still_blocked,),
    "aws_s3_bucket_object_lock_configuration": (_locked_without_versions,),
    "aws_s3_bucket_policy": (_bucket_policy, _still_blocked),
    "aws_s3_bucket_replication_configuration": (_replicated_without_versions,),
}
