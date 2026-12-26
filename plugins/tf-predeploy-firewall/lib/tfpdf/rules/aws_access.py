"""Who can reach what: access granted wider than the configuration around it intends.

Each rule judges an access decision that is written down (an action list, a protocol, a route
without an authorizer next to one that has an authorizer available) and that a reviewer can be
asked about, never the mere absence of a hardening option.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase

from ..parser import Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph, Reference, Statement, field_values
from .base import FileInput


def _literal(block: NestedBlock | Resource, name: str) -> str | None:
    attribute = block.attributes.get(name)
    if attribute is None or not attribute.is_literal:
        return None
    return attribute.raw_value


def _matches_any(pattern: str, actions: tuple[str, ...]) -> list[str]:
    """The actions an IAM action pattern such as "iam:Put*" grants."""
    lowered = pattern.lower()
    return [action for action in actions if fnmatchcase(action.lower(), lowered)]


#: Policies whose statements are identity policies: they grant whoever holds them.
_IDENTITY_POLICY_TYPES = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_iam_role",
    }
)


def identity_statements(graph: ModuleGraph, resource: Resource) -> list[Statement]:
    """The allowing statements of an identity policy written in this resource."""
    if resource.kind is Kind.DATA and resource.type == "aws_iam_policy_document":
        statements = graph.statements(resource)
    elif resource.kind is Kind.RESOURCE and resource.type in _IDENTITY_POLICY_TYPES:
        statements = [
            statement for statement in graph.statements(resource) if statement.resource is resource
        ]
        if resource.type == "aws_iam_role":
            # assume_role_policy is a trust policy, not something the role may do.
            statements = [statement for statement in statements if not statement.has_principal]
    else:
        return []
    return [
        statement for statement in statements if statement.allows and not statement.has_principal
    ]


# --- iam_privilege_escalation_wildcard_roles ---------------------------------------

#: IAM actions that let a principal raise its own permissions when it may apply them to its
#: own role, user or group.
_ESCALATION_ACTIONS = (
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:PutGroupPolicy",
    "iam:UpdateAssumeRolePolicy",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AddUserToGroup",
)
#: Conditions that pin what the escalation actions can attach.
_ESCALATION_GUARD_KEYS = frozenset({"iam:permissionsboundary", "iam:policyarn"})
_IAM_IDENTITY_ARN_RE = re.compile(r":(role|user|group|policy)/(.*)$")


class IamPrivilegeEscalationWildcardRolesRule:
    """Detect an identity policy that grants IAM write actions on a wildcard set of roles,
    users or policies: the holder can attach AdministratorAccess to itself."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            for statement in identity_statements(graph, resource):
                if statement.condition_keys & _ESCALATION_GUARD_KEYS:
                    continue
                if any(action.strip() == "*" for action in statement.actions):
                    continue  # iam_wildcard reports Action "*"
                granted = sorted(
                    {
                        action
                        for pattern in statement.actions
                        for action in _matches_any(pattern, _ESCALATION_ACTIONS)
                    }
                )
                if not granted:
                    continue
                targets = [
                    target for target in statement.resources if _is_wildcard_identity(target)
                ]
                if not targets:
                    continue
                shown_actions = ", ".join(granted[:3]) + (
                    f" and {len(granted) - 3} more" if len(granted) > 3 else ""
                )
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=statement.line or resource.def_range.start.line,
                        category=Category.PERMISSIVE_IAM,
                        rule_name="iam_privilege_escalation_wildcard_roles",
                        severity=Severity.HIGH,
                        resource=resource.address(),
                        message=(
                            f"{resource.address()} allows {shown_actions} on {targets[0]} — any "
                            "role or user holding it whose own name matches can attach "
                            "AdministratorAccess to itself or rewrite another role's trust "
                            "policy, which makes it an administrator of the account"
                        ),
                        suggestion=(
                            "Grant these actions only with a condition on "
                            "iam:PermissionsBoundary (or iam:PolicyARN), or list the exact roles "
                            "the holder manages, excluding its own."
                        ),
                    )
                )
        return findings


def _is_wildcard_identity(resource_text: str) -> bool:
    """Whether a resource ARN names every role, user, group or policy matching a pattern."""
    text = resource_text.strip()
    if text == "*":
        return True
    match = _IAM_IDENTITY_ARN_RE.search(text)
    if match is None or match.group(2).startswith("aws-service-role/"):
        return False  # Only an AWS service can take a service-linked role.
    return "*" in match.group(2)


# --- apigatewayv2_route_without_authorizer ------------------------------------------

_ROUTE_KEY_RE = re.compile(r"^\s*\"?(ANY|GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\S+?)\"?\s*$")
_MUTATING_OR_ANY = frozenset({"ANY", "POST", "PUT", "PATCH", "DELETE"})
#: Path words that name an endpoint meant to be called before any login.
_PUBLIC_PATH_WORDS = re.compile(
    r"health|ping|status|webhook|callback|login|logout|signup|sign-up|register|"
    r"auth|token|oauth|public|verify|confirm|password-reset",
    re.IGNORECASE,
)


class Apigatewayv2RouteWithoutAuthorizerRule:
    """Detect HTTP API routes accepting writes without an authorizer, in a module that has
    authentication available (an authorizer or a Cognito user pool)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        if not graph.managed("aws_apigatewayv2_authorizer", "aws_cognito_user_pool"):
            return []
        websocket_apis = {
            api.name
            for api in graph.managed("aws_apigatewayv2_api")
            if _literal(api, "protocol_type") == "WEBSOCKET"
        }
        findings: list[Finding] = []
        for route in file_input.head_resources:
            if route.kind is not Kind.RESOURCE or route.type != "aws_apigatewayv2_route":
                continue
            if any(
                reference.type == "aws_apigatewayv2_api" and reference.name in websocket_apis
                for reference in graph.attribute_references(route, "api_id")
            ):
                continue
            authorization = route.attributes.get("authorization_type")
            if authorization is not None and not (
                authorization.is_literal and authorization.raw_value == "NONE"
            ):
                continue
            route_key = route.attributes.get("route_key")
            if route_key is None:
                continue
            key_text = graph.value_text(route, route_key)
            match = _ROUTE_KEY_RE.match(route_key.raw_value if route_key.is_literal else key_text)
            if match is None or match.group(1) not in _MUTATING_OR_ANY:
                continue
            method, path = match.groups()
            paths = self._paths(graph, route, path)
            private = [p for p in paths if not _PUBLIC_PATH_WORDS.search(p)]
            if not private:
                continue
            findings.append(
                Finding(
                    file=file_input.path,
                    line=route_key.range.start.line or route.def_range.start.line,
                    category=Category.PUBLIC_EXPOSURE,
                    rule_name="apigatewayv2_route_without_authorizer",
                    severity=Severity.HIGH,
                    resource=route.address(),
                    message=(
                        f"{route.address()} accepts {method} on {', '.join(private[:5])}"
                        f"{' and more' if len(private) > 5 else ''} with no authorizer, while "
                        "this module defines authentication — anyone on the internet can call "
                        "it without a token"
                    ),
                    suggestion=(
                        'Set `authorization_type = "JWT"` (or "AWS_IAM", "CUSTOM") and '
                        "`authorizer_id` on this route; keep NONE only for endpoints that must "
                        "be public, such as a health check."
                    ),
                )
            )
        return findings

    @staticmethod
    def _paths(graph: ModuleGraph, route: Resource, path: str) -> list[str]:
        """The concrete paths a route key template stands for, through the local map the
        route iterates over."""
        fields = re.findall(r"\$\{\s*each\.value\.([\w-]+)\s*\}", path)
        if not fields:
            return [path]
        values = field_values(graph, route, f"each.value.{fields[0]}")
        if not values:
            return [path]
        return [
            re.sub(r"\$\{\s*each\.value\.[\w-]+\s*\}", value.strip().strip('"'), path)
            for value in values
        ]


# --- cognito_user_writable_privilege_attribute ------------------------------------

_PRIVILEGE_ATTRIBUTE_RE = re.compile(
    r"^(?:roles?|groups?|tenant(?:_?id)?|org(?:_?id)?|organi[sz]ation(?:_?id)?|account_?id|"
    r"is_?admin|admin|permissions?|scopes?|plan|tier|access_?level|user_?type)$",
    re.IGNORECASE,
)


class CognitoUserWritablePrivilegeAttributeRule:
    """Detect a mutable custom attribute that names a role or tenant, which an app client lets
    every user write on their own profile."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for pool in file_input.head_resources:
            if pool.kind is not Kind.RESOURCE or pool.type != "aws_cognito_user_pool":
                continue
            attributes = [
                block
                for block in pool.blocks
                if block.type == "schema"
                and _PRIVILEGE_ATTRIBUTE_RE.match(_literal(block, "name") or "")
                and _literal(block, "mutable") != "false"
            ]
            if not attributes:
                continue
            clients = [
                client
                for client in graph.managed("aws_cognito_user_pool_client")
                if any(
                    reference.type == pool.type and reference.name == pool.name
                    for reference in graph.attribute_references(client, "user_pool_id")
                )
            ]
            for block in attributes:
                name = _literal(block, "name") or ""
                writers = [
                    client.address()
                    for client in clients
                    if self._client_writes(client, f"custom:{name}")
                ]
                if not writers:
                    continue
                self_signup = _self_signup(pool)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=block.range.start.line,
                        category=Category.PERMISSIVE_IAM,
                        rule_name="cognito_user_writable_privilege_attribute",
                        severity=Severity.HIGH,
                        resource=pool.address(),
                        message=(
                            f'{pool.address()} lets users write their own "custom:{name}" '
                            f"through {', '.join(writers)}"
                            + (" (and anyone may sign up)" if self_signup else "")
                            + " — a user can call UpdateUserAttributes with their own token and "
                            f"give themselves any {name}, which the application then trusts"
                        ),
                        suggestion=(
                            f'Set `mutable = false` on "{name}" if it never changes, and list '
                            "write_attributes on every client without custom:" + name + "; set it "
                            "from the backend with AdminUpdateUserAttributes."
                        ),
                    )
                )
        return findings

    @staticmethod
    def _client_writes(client: Resource, attribute_name: str) -> bool:
        write_attributes = client.attributes.get("write_attributes")
        if write_attributes is None:
            return True  # a client without the list may write every writable attribute
        if not write_attributes.is_literal:
            return False
        return attribute_name in write_attributes.elements


def _self_signup(pool: Resource) -> bool:
    for block in pool.blocks:
        if block.type == "admin_create_user_config":
            return _literal(block, "allow_admin_create_user_only") != "true"
    return True


# --- cloudfront_origin_http_only ----------------------------------------------------

_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class CloudfrontOriginHttpOnlyRule:
    """Detect a CloudFront custom origin reached over plain HTTP."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for distribution in file_input.head_resources:
            if (
                distribution.kind is not Kind.RESOURCE
                or distribution.type != "aws_cloudfront_distribution"
            ):
                continue
            for origin in distribution.blocks:
                if origin.type != "origin":
                    continue
                for config in origin.blocks:
                    if config.type != "custom_origin_config":
                        continue
                    policy = config.attributes.get("origin_protocol_policy")
                    if policy is None or not policy.is_literal or policy.raw_value != "http-only":
                        continue
                    domain = origin.attributes.get("domain_name")
                    domain_text = graph.value_text(distribution, domain) if domain else ""
                    if "s3-website" in domain_text or "website_endpoint" in domain_text:
                        continue  # S3 website endpoints only speak HTTP
                    origin_id = _literal(origin, "origin_id")
                    carries_credentials = self._carries_credentials(distribution, origin_id)
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=policy.range.start.line,
                            category=Category.ENCRYPTION_DISABLED,
                            rule_name="cloudfront_origin_http_only",
                            severity=Severity.HIGH if carries_credentials else Severity.MEDIUM,
                            resource=distribution.address(),
                            message=(
                                f'{distribution.address()} reaches origin "{origin_id}" over '
                                'plain HTTP (origin_protocol_policy = "http-only")'
                                + (
                                    " while forwarding writes or headers to it — tokens, "
                                    "cookies and request bodies cross the network unencrypted"
                                    if carries_credentials
                                    else " — responses cross the network unencrypted between "
                                    "CloudFront and the origin"
                                )
                            ),
                            suggestion=(
                                'Use origin_protocol_policy = "https-only" with a certificate on '
                                "the origin's HTTPS listener."
                            ),
                        )
                    )
        return findings

    @staticmethod
    def _carries_credentials(distribution: Resource, origin_id: str | None) -> bool:
        for behavior in distribution.blocks:
            if behavior.type not in ("default_cache_behavior", "ordered_cache_behavior"):
                continue
            if origin_id is not None and _literal(behavior, "target_origin_id") != origin_id:
                continue
            methods = behavior.attributes.get("allowed_methods")
            if (
                methods is not None
                and methods.is_literal
                and _WRITE_METHODS & set(methods.elements)
            ):
                return True
            if "origin_request_policy_id" in behavior.attributes:
                return True
        return False


# --- iam_write_access_to_cloudtrail_bucket -------------------------------------------

_DESTRUCTIVE_S3_ACTIONS = (
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "s3:PutObject",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:PutLifecycleConfiguration",
    "s3:PutBucketVersioning",
    "s3:DeleteBucket",
)


class IamWriteAccessToCloudtrailBucketRule:
    """Detect an identity policy that may delete or overwrite the objects of the bucket
    CloudTrail writes to."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        trail_buckets: list[tuple[Resource, Reference]] = []
        for trail in graph.managed("aws_cloudtrail"):
            for reference in graph.attribute_references(trail, "s3_bucket_name"):
                if reference.type == "aws_s3_bucket":
                    trail_buckets.append((trail, reference))
        if not trail_buckets:
            return []
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            for statement in identity_statements(graph, resource):
                granted = sorted(
                    {
                        action
                        for pattern in statement.actions
                        for action in _matches_any(pattern, _DESTRUCTIVE_S3_ACTIONS)
                    }
                )
                if not granted:
                    continue
                for trail, bucket in trail_buckets:
                    if not any(
                        self._names_bucket(graph, resource, text, bucket)
                        for text in statement.resources
                    ):
                        continue
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=statement.line or resource.def_range.start.line,
                            category=Category.AUDIT_DISABLED,
                            rule_name="iam_write_access_to_cloudtrail_bucket",
                            severity=Severity.HIGH,
                            resource=resource.address(),
                            message=(
                                f"{resource.address()} allows {', '.join(granted[:3])}"
                                f"{' and more' if len(granted) > 3 else ''} on "
                                f"{bucket.address()}, where {trail.address()} writes the "
                                "account's audit log — whoever holds it can erase the record "
                                "of what they did"
                            ),
                            suggestion=(
                                f"Exclude {bucket.address()} from this statement; only "
                                "CloudTrail, through the bucket policy, should write there."
                            ),
                        )
                    )
                    break
        return findings

    @staticmethod
    def _names_bucket(graph: ModuleGraph, resource: Resource, text: str, bucket: Reference) -> bool:
        if bucket.key and f'"{bucket.key}"' in text and ("!=" in text or " if " in text):
            return False  # a for expression that filters this bucket out
        for reference in graph.references(resource, text):
            if reference.type != bucket.type or reference.name != bucket.name:
                continue
            if not reference.key or not bucket.key or reference.key == bucket.key:
                return True
        return False


# --- service_principal_without_source_condition -------------------------------------

_DELIVERY_ACTIONS = ("sns:Publish", "sqs:SendMessage", "lambda:InvokeFunction")
#: Condition keys that tie a service principal to this account's own resources.
_SOURCE_KEYS = frozenset(
    {
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:sourceowner",
        "aws:sourceorgid",
        "aws:sourceorgpaths",
        "aws:sourcevpce",
    }
)


class ServicePrincipalWithoutSourceConditionRule:
    """Detect a resource policy letting an AWS service deliver to a topic, queue or function
    without saying on whose behalf: the same service, driven by any other AWS account, may
    then deliver too (the confused deputy)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is Kind.RESOURCE and resource.type == "aws_lambda_permission":
                finding = self._lambda_permission(file_input, resource)
                if finding is not None:
                    findings.append(finding)
                continue
            if not (
                (resource.kind is Kind.DATA and resource.type == "aws_iam_policy_document")
                or (
                    resource.kind is Kind.RESOURCE
                    and resource.type
                    in (
                        "aws_sns_topic_policy",
                        "aws_sqs_queue_policy",
                        "aws_sns_topic",
                        "aws_sqs_queue",
                    )
                )
            ):
                continue
            for statement in graph.statements(resource):
                if not statement.allows or statement.condition_keys & _SOURCE_KEYS:
                    continue
                services = [
                    service
                    for service in statement.service_principals()
                    if service.endswith(".amazonaws.com") or "amazonaws.com" in service
                ]
                if not services:
                    continue
                granted = sorted(
                    {
                        action
                        for pattern in statement.actions
                        for action in _matches_any(pattern, _DELIVERY_ACTIONS)
                    }
                )
                if not granted:
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=statement.line or resource.def_range.start.line,
                        category=Category.PERMISSIVE_IAM,
                        rule_name="service_principal_without_source_condition",
                        severity=Severity.MEDIUM,
                        resource=resource.address(),
                        message=(
                            f"{resource.address()} lets {', '.join(services)} call "
                            f"{', '.join(granted)} with no aws:SourceArn or aws:SourceAccount "
                            "condition — a rule, bucket or topic in any other AWS account can "
                            "make that service deliver here too"
                        ),
                        suggestion=(
                            "Add a condition on aws:SourceArn (the sending resource) or "
                            "aws:SourceAccount (this account)."
                        ),
                    )
                )
        return findings

    @staticmethod
    def _lambda_permission(file_input: FileInput, permission: Resource) -> Finding | None:
        principal = _literal(permission, "principal")
        if principal is None or not principal.endswith(".amazonaws.com"):
            return None
        if "source_arn" in permission.attributes or "source_account" in permission.attributes:
            return None
        if "event_source_token" in permission.attributes:
            return None
        return Finding(
            file=file_input.path,
            line=permission.attributes["principal"].range.start.line,
            category=Category.PERMISSIVE_IAM,
            rule_name="service_principal_without_source_condition",
            severity=Severity.MEDIUM,
            resource=permission.address(),
            message=(
                f"{permission.address()} lets {principal} invoke the function with neither "
                "source_arn nor source_account — that service, driven by any other AWS account, "
                "can invoke it too"
            ),
            suggestion="Set source_arn to the resource allowed to invoke the function.",
        )
