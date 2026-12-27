"""Resources that are each valid and that the cloud refuses, or ignores, together.

An ECS task whose size Fargate does not sell, a function placed in a VPC by a role that may not do
it, a policy that names a bucket where it needs the objects. Each rule starts `experimental`.
"""

from __future__ import annotations

import re

from ..hcl.ast import FunctionCallExpr, TupleConsExpr
from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph, Statement
from .base import FileInput
from .cross_resource import role_policy_text
from .iam_reach import policy_statements_of
from .missing_protection import as_list, finding, managed, value, values

# --- ECS on Fargate -------------------------------------------------------

#: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html
#: CPU units -> the memory sizes sold with them, in MiB.
_GIB = 1024
_FARGATE_MEMORY: dict[int, tuple[int, ...]] = {
    256: (512, _GIB, 2 * _GIB),
    512: tuple(range(_GIB, 4 * _GIB + 1, _GIB)),
    1024: tuple(range(2 * _GIB, 8 * _GIB + 1, _GIB)),
    2048: tuple(range(4 * _GIB, 16 * _GIB + 1, _GIB)),
    4096: tuple(range(8 * _GIB, 30 * _GIB + 1, _GIB)),
    8192: tuple(range(16 * _GIB, 60 * _GIB + 1, 4 * _GIB)),
    16384: tuple(range(32 * _GIB, 120 * _GIB + 1, 8 * _GIB)),
    32768: (60 * _GIB, 120 * _GIB, 244 * _GIB),
}


class FargateTaskRefusedRule:
    """A Fargate task, or the service that runs it, set up in a way ECS does not accept."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        problems: list[tuple[Resource, int, str]] = []
        for task in managed(file_input, "aws_ecs_task_definition"):
            problem = _fargate_task_problem(task)
            if problem is not None:
                problems.append((task, *problem))
        services = list(managed(file_input, "aws_ecs_service"))
        graph = ModuleGraph(file_input)
        for service in services:
            problem = _service_problem(graph, service)
            if problem is not None:
                problems.append((service, *problem))
        for resource, line, explanation in problems:
            findings.append(
                finding(
                    file_input,
                    resource,
                    line,
                    "fargate_task_refused",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"ECS refuses {resource.address()}: {explanation}",
                )
            )
        return findings


def _fargate_task_problem(task: Resource) -> tuple[int, str] | None:
    compatibilities = task.attributes.get("requires_compatibilities")
    if compatibilities is None or "FARGATE" not in values(compatibilities):
        return None
    missing = [name for name in ("cpu", "memory") if name not in task.attributes]
    if missing:
        return (
            compatibilities.range.start.line,
            f"a Fargate task must set {' and '.join(missing)} on the task itself",
        )
    network_mode = value(task, "network_mode")
    if "network_mode" not in task.attributes or network_mode not in (None, "awsvpc"):
        return (
            (task.attributes.get("network_mode") or compatibilities).range.start.line,
            'a Fargate task needs network_mode = "awsvpc"',
        )
    cpu, memory = value(task, "cpu") or "", value(task, "memory") or ""
    if not (cpu.isdigit() and memory.isdigit()):
        return None
    line = task.attributes["cpu"].range.start.line
    sizes = _FARGATE_MEMORY.get(int(cpu))
    if sizes is None:
        return line, f"Fargate sells no task of {cpu} CPU units"
    if int(memory) in sizes:
        return None
    return line, (
        f"with {cpu} CPU units Fargate takes {sizes[0]} to {sizes[-1]} MiB of memory in fixed "
        f"steps, and {memory} is not one of them"
    )


def _service_problem(graph: ModuleGraph, service: Resource) -> tuple[int, str] | None:
    if value(service, "launch_type") == "FARGATE" and not any(
        block.type == "network_configuration" or "network_configuration" in block.labels
        for block in service.blocks
    ):
        return service.attributes["launch_type"].range.start.line, (
            "a Fargate service needs a network_configuration block naming its subnets"
        )
    for block in service.blocks:
        if block.type != "load_balancer":
            continue
        group_attribute = block.attributes.get("target_group_arn")
        # network_configuration is what a task in awsvpc mode needs, and only that.
        if group_attribute is not None and any(
            other.type == "network_configuration" for other in service.blocks
        ):
            group = referenced_resource(graph, service, group_attribute, "aws_lb_target_group")
            if group is not None and _registers_instances(group):
                return group_attribute.range.start.line, (
                    f"its tasks have an address of their own, and {group.address()} registers "
                    'instances; set target_type = "ip" on it'
                )
        name = value(block, "container_name")
        task_attribute = service.attributes.get("task_definition")
        task = (
            referenced_resource(graph, service, task_attribute, "aws_ecs_task_definition")
            if task_attribute is not None
            else None
        )
        containers = _container_names(task) if task is not None else None
        if name and task is not None and containers and name not in containers:
            return block.attributes["container_name"].range.start.line, (
                f'container_name = "{name}" is not a container of {task.address()}, which has '
                + ", ".join(f'"{container}"' for container in containers)
            )
    return None


def referenced_resource(
    graph: ModuleGraph, resource: Resource, attribute: Attribute, resource_type: str
) -> Resource | None:
    """The one resource of this type an argument points at."""
    found = {
        reference.name
        for reference in graph.references(resource, graph.value_text(resource, attribute))
        if reference.type == resource_type
    }
    if len(found) != 1:
        return None
    return graph.find(Kind.RESOURCE, resource_type, found.pop())


def _registers_instances(group: Resource) -> bool:
    return "target_type" not in group.attributes or value(group, "target_type") == "instance"


def _container_names(task: Resource) -> list[str] | None:
    """The names of the task's containers, or None unless all of them are known."""
    definitions = task.attributes.get("container_definitions")
    if definitions is None or not definitions.objects:
        return None
    call = definitions.expression
    written = call.args[0] if isinstance(call, FunctionCallExpr) and call.args else call
    if isinstance(written, TupleConsExpr) and len(written.exprs) != len(definitions.objects):
        return None  # One container comes from a local or a variable.
    names = [value(container, "name") for container in definitions.objects]
    known = [name for name in names if name]
    return known if len(known) == len(names) else None


# --- KMS ------------------------------------------------------------------


class KmsKeyPolicyLockoutRule:
    """A key policy that lets nobody change it, which KMS refuses."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for key in managed(file_input, "aws_kms_key"):
            policy = key.attributes.get("policy")
            if policy is None or "bypass_policy_lockout_safety_check" in key.attributes:
                continue
            allowed = _allowed_actions(graph, file_input, key, policy)
            if not allowed or any(_may_change_key_policy(action) for action in allowed):
                continue
            findings.append(
                finding(
                    file_input,
                    key,
                    policy.range.start.line,
                    "kms_key_policy_lockout",
                    Category.PERMISSIVE_IAM,
                    Severity.HIGH,
                    f"the policy of {key.address()} lets nobody administer the key, and KMS "
                    "refuses a policy that could never be changed — add a statement allowing "
                    "kms:* to the root of the account",
                )
            )
        return findings


def _allowed_actions(
    graph: ModuleGraph, file_input: FileInput, resource: Resource, policy: Attribute
) -> list[str]:
    """Every action the policy allows, or nothing when part of it cannot be read."""
    document = _policy_document(graph, resource, policy)
    if document is not None:
        if any(name.endswith("_policy_documents") for name in document.attributes):
            return []
        if any(block.type == "dynamic" for block in document.blocks):
            return []
        statements = graph.statements(document)
        if any(statement.not_actions for statement in statements):
            return []
        return [action for s in statements if s.allows for action in s.actions]
    written = policy_statements_of(file_input, policy)
    if any("Action" not in statement for statement in written):
        return []
    return [
        action
        for statement in written
        if statement.get("Effect") == "Allow"
        for action in as_list(statement["Action"])
    ]


def _policy_document(graph: ModuleGraph, resource: Resource, policy: Attribute) -> Resource | None:
    found = re.fullmatch(
        r"data\.aws_iam_policy_document\.([\w-]+)(?:\[0\])?\.json",
        graph.value_text(resource, policy),
    )
    return graph.find(Kind.DATA, "aws_iam_policy_document", found.group(1)) if found else None


def _may_change_key_policy(action: str) -> bool:
    """Whether an action covers kms:PutKeyPolicy. One that is not a plain name may."""
    if not re.fullmatch(r"[\w:*?-]+", action):
        return True
    pattern = re.escape(action.lower()).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(pattern, "kms:putkeypolicy") is not None


# --- S3 -------------------------------------------------------------------

_OBJECT_ACTION_RE = re.compile(
    r"s3:(?:Get|Put|Delete|Restore|Replicate)Object\w*\*?|s3:AbortMultipartUpload", re.IGNORECASE
)
#: A bucket and nothing after it: "arn:aws:s3:::data", aws_s3_bucket.data.arn, or the output of the
#: registry module.
_BUCKET_ONLY_RE = re.compile(
    r"arn:aws[\w-]*:s3:::[^/*]+"
    r"|(?:\$\{)?(?:data\.)?aws_s3_bucket\.[\w-]+(?:\[[^\]]*\])?\.arn\}?"
    r"|(?:\$\{)?module\.[\w-]+(?:\[[^\]]*\])?\.s3_bucket_arn\}?"
)


class S3ObjectActionOnBucketArnRule:
    """A statement about objects that names only the bucket, and so covers none of them."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for resource in file_input.head_resources:
            if not resource.type.startswith(("aws_iam_", "aws_s3_bucket_policy")):
                continue
            for statement in graph.statements(resource):
                action = _uncovered_object_action(graph, statement)
                if not action:
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        statement.line,
                        "s3_object_action_on_bucket_arn",
                        Category.TUTORIAL_PATTERN,
                        Severity.MEDIUM,
                        f"{resource.address()} gives {action} on the bucket itself — the action "
                        "applies to objects, so the statement has no effect; add the objects, "
                        'as in "arn:aws:s3:::bucket/*"',
                    )
                )
                break
        return findings


def _uncovered_object_action(graph: ModuleGraph, statement: Statement) -> str:
    resources = [graph.with_locals_written_out(written) for written in statement.resources]
    if not resources or not all(
        _BUCKET_ONLY_RE.fullmatch(written) and "${" not in written.removeprefix("${")
        for written in resources
    ):
        return ""
    return next((action for action in statement.actions if _OBJECT_ACTION_RE.fullmatch(action)), "")


# --- Lambda ---------------------------------------------------------------

#: What lets a function place its network interfaces in a VPC.
_VPC_ACCESS_RE = re.compile(
    r"AWSLambdaVPCAccessExecutionRole|AWSLambdaENIManagementAccess|AdministratorAccess"
    r"|PowerUserAccess|AmazonVPCFullAccess|AmazonEC2FullAccess"
    r'|ec2:(?:CreateNetworkInterface|Create\*|CreateNetwork\*|\*)|"\*"',
    re.IGNORECASE,
)
#: AWS policies known not to give that access. Any other one may.
_WITHOUT_VPC_ACCESS_RE = re.compile(
    r"arn:aws:iam::aws:policy/(?:service-role/)?(?:AWSLambdaBasicExecutionRole|AWSXRay\w+|AmazonS3\w+"
    r"|AmazonDynamoDB\w+|AmazonSQS\w+|AmazonSNS\w+|CloudWatchLogs\w+|SecretsManagerReadWrite)\b"
)
_UNKNOWN_PART_RE = re.compile(
    r"\b(?:var|local|module|each|data\.aws_iam_policy)\.|\bfile\(|\btemplatefile\("
)
_ROLE_POLICY_TYPES = (
    "aws_iam_role_policy",
    "aws_iam_role_policy_attachment",
    "aws_iam_role_policy_attachments_exclusive",
    "aws_iam_policy_attachment",
)


class LambdaVpcPermissionMissingRule:
    """A Lambda function in a VPC whose role may not create the network interfaces it needs."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for function in managed(file_input, "aws_lambda_function"):
            network = _vpc_config(function)
            role_attribute = function.attributes.get("role")
            if network is None or role_attribute is None:
                continue
            role = referenced_resource(graph, function, role_attribute, "aws_iam_role")
            if role is None or not _surely_without_vpc_access(graph, role):
                continue
            findings.append(
                finding(
                    file_input,
                    function,
                    network.range.start.line,
                    "lambda_vpc_permission_missing",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"{function.address()} runs in a VPC, and {role.address()} may not create "
                    "network interfaces — Lambda refuses the function; attach "
                    "AWSLambdaVPCAccessExecutionRole to the role",
                )
            )
        return findings


def _vpc_config(function: Resource) -> NestedBlock | None:
    for block in function.blocks:
        if block.type != "vpc_config":
            continue
        # An empty list, or one that cannot be read, may mean no VPC.
        subnets = block.attributes.get("subnet_ids")
        if subnets is not None and (values(subnets) or subnets.reference_roots):
            if {"var", "local", "each"} & set(subnets.reference_roots):
                return None
            return block
    return None


def _surely_without_vpc_access(graph: ModuleGraph, role: Resource) -> bool:
    for resource in graph.managed(*_ROLE_POLICY_TYPES):
        # `role = each.value`: the policy may be for this role.
        owner = resource.attributes.get("role") or resource.attributes.get("roles")
        if owner is None or "aws_iam_role." not in graph.value_text(resource, owner):
            return False
    for module in graph.resources:
        if module.kind is Kind.MODULE and re.search(
            rf"\baws_iam_role\.{re.escape(role.name)}\b", graph.resource_text(module)
        ):
            return False  # The module may attach the policy.
    text = role_policy_text(role.name, graph.resources, graph.sources)
    if _VPC_ACCESS_RE.search(text) or _UNKNOWN_PART_RE.search(text):
        return False
    return "arn:aws:iam::aws:" not in _WITHOUT_VPC_ACCESS_RE.sub("", text)


# --- Kubernetes -----------------------------------------------------------

_WORKLOADS = (
    "kubernetes_daemonset",
    "kubernetes_daemon_set_v1",
    "kubernetes_deployment",
    "kubernetes_deployment_v1",
    "kubernetes_stateful_set",
    "kubernetes_stateful_set_v1",
)
_QUANTITY_RE = re.compile(r"(\d+(?:\.\d+)?)(m|k|M|G|T|Ki|Mi|Gi|Ti)?")
_QUANTITY_UNITS = {
    "": 1.0,
    "m": 1e-3,
    "k": 1e3,
    "M": 1e6,
    "G": 1e9,
    "T": 1e12,
    "Ki": 1024.0,
    "Mi": 1024.0**2,
    "Gi": 1024.0**3,
    "Ti": 1024.0**4,
}


class K8sWorkloadRefusedRule:
    """A workload that does not select its own pods, or asks for more than its limit."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for workload in managed(file_input, *_WORKLOADS):
            for spec in child_blocks(workload, "spec"):
                problem = _selector_problem(spec) or _resources_problem(spec)
                if problem is None:
                    continue
                line, explanation = problem
                findings.append(
                    finding(
                        file_input,
                        workload,
                        line,
                        "k8s_workload_refused",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"Kubernetes refuses {workload.address()}: {explanation}",
                    )
                )
        return findings


# --- principals -------------------------------------------------------------

#: Policies attached to a user, a group or a role, which is then the principal.
_IDENTITY_POLICIES = {
    "aws_iam_policy": "policy",
    "aws_iam_group_policy": "policy",
    "aws_iam_role_policy": "policy",
    "aws_iam_user_policy": "policy",
}
#: Policies attached to a resource, which must say whom they admit.
_RESOURCE_POLICIES = {
    "aws_iam_role": "assume_role_policy",
    "aws_kms_key": "policy",
    "aws_kms_key_policy": "policy",
    "aws_s3_bucket_policy": "policy",
    "aws_secretsmanager_secret_policy": "policy",
    "aws_sns_topic_policy": "policy",
    "aws_sqs_queue_policy": "policy",
}


class PolicyPrincipalRefusedRule:
    """A resource policy that admits nobody by name, or an identity policy that names somebody."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for resource in managed(file_input, *_IDENTITY_POLICIES, *_RESOURCE_POLICIES):
            needs_principal = resource.type in _RESOURCE_POLICIES
            argument = {**_IDENTITY_POLICIES, **_RESOURCE_POLICIES}[resource.type]
            policy = resource.attributes.get(argument)
            if policy is None:
                continue
            named = _statements_naming_someone(file_input, graph, resource, policy)
            if needs_principal and False in named:
                explanation = (
                    "a statement has no Principal, and this policy must say whom it admits"
                )
            elif not needs_principal and True in named:
                explanation = (
                    "a statement has a Principal, and the policy of a user, a group or a role "
                    "takes none; a trust policy goes in assume_role_policy"
                )
            else:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    policy.range.start.line,
                    "policy_principal_refused",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"AWS refuses the {argument} of {resource.address()}: {explanation}",
                )
            )
        return findings


def _statements_naming_someone(
    file_input: FileInput, graph: ModuleGraph, resource: Resource, policy: Attribute
) -> list[bool]:
    """For each statement that can be read in full, whether it has a principal."""
    document_name = re.fullmatch(
        r"data\.aws_iam_policy_document\.([\w-]+)\.(?:minified_)?json",
        graph.value_text(resource, policy),
    )
    if document_name is not None:
        document = graph.find(Kind.DATA, "aws_iam_policy_document", document_name[1])
        if document is None:
            return []
        return [
            any(block.type in ("principals", "not_principals") for block in statement.blocks)
            for statement in document.blocks
            if statement.type == "statement"
            and not any(block.type == "dynamic" for block in statement.blocks)
        ]
    if policy.objects:
        return [
            not {"Principal", "NotPrincipal"}.isdisjoint(statement.attributes)
            for written in policy.objects
            if "Statement" in written.attributes
            for statement in written.attributes["Statement"].objects
            if not statement.partial and "Effect" in statement.attributes
        ]
    return [
        not {"Principal", "NotPrincipal"}.isdisjoint(statement)
        for statement in policy_statements_of(file_input, policy)
        if "Effect" in statement
    ]


#: Resource type -> the arguments that name what it sets, and what happens when two of them name the
#: same thing.
_NAMED_ONCE: dict[str, tuple[tuple[str, ...], str]] = {
    "aws_cloudwatch_metric_alarm": (
        ("alarm_name",),
        "an account has one alarm of a name, so the second replaces the first",
    ),
    "aws_lambda_permission": (
        ("function_name", "statement_id"),
        "AWS refuses the second statement it receives",
    ),
    "aws_networkfirewall_logging_configuration": (
        ("firewall_arn",),
        "a firewall has one logging configuration, so each apply undoes one of the two",
    ),
    **{
        resource_type: ((argument,), "both ask for the same name, and the cloud gives it only once")
        for resource_type, argument in (
            ("aws_iam_role", "name"),
            ("aws_lambda_function", "function_name"),
            ("aws_s3_bucket", "bucket"),
            ("aws_sqs_queue", "name"),
            ("elasticsearch_index_template", "name"),
            ("google_compute_global_address", "name"),
            ("google_compute_global_forwarding_rule", "name"),
            ("google_service_account", "account_id"),
            ("google_storage_bucket", "name"),
            ("opensearch_index_template", "name"),
        )
    },
    "azurerm_api_management_api_operation_policy": (
        ("api_management_name", "resource_group_name", "api_name", "operation_id"),
        "an operation has one policy, so Azure keeps one of the two",
    ),
}
#: What tells apart two resources that name the same thing.
_TELLING_APART = ("count", "for_each", "provider", "project", "region", "qualifier")


class SameSettingTwiceRule:
    """Two resources that set the same thing, where there is only one: usually a copied block whose
    name was not changed."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for resource in managed(file_input, *_NAMED_ONCE):
            names, consequence = _NAMED_ONCE[resource.type]
            what_it_sets = _what_it_sets(graph, resource)
            others = [
                other.address()
                for other in graph.managed(resource.type)
                if other.address() < resource.address()
                and _what_it_sets(graph, other) == what_it_sets
            ]
            if what_it_sets is None or not others:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.attributes[names[-1]].range.start.line,
                    "same_setting_twice",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"{resource.address()} has the same {' and '.join(names)} as {others[0]}: "
                    f"{consequence}",
                )
            )
        return findings


def _what_it_sets(graph: ModuleGraph, resource: Resource) -> tuple[str, ...] | None:
    """The text of the arguments that name what a resource sets, or None when one is absent or
    changes with each instance."""
    names, _ = _NAMED_ONCE[resource.type]
    if not {*names} <= {*resource.attributes}:
        return None
    texts = tuple(
        graph.value_text(resource, resource.attributes[name]) if name in resource.attributes else ""
        for name in (*names, *_TELLING_APART)
    )
    return None if any("count.index" in text for text in texts) else texts


# --- labels -----------------------------------------------------------------

#: What Kubernetes accepts as the value of a label.
_LABEL_VALUE_RE = re.compile(r"(?:[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?")


class K8sLabelRefusedRule:
    """A label whose value Kubernetes does not accept."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or not resource.type.startswith("kubernetes_"):
                continue
            for block in (nested for child in resource.blocks for nested in child.walk()):
                labels = block.attributes.get("labels")
                if block.type != "metadata" or labels is None:
                    continue
                for name, label in (
                    pair for written in labels.objects for pair in written.attributes.items()
                ):
                    if not label.is_literal or _LABEL_VALUE_RE.fullmatch(label.raw_value):
                        continue
                    findings.append(
                        finding(
                            file_input,
                            resource,
                            label.range.start.line or labels.range.start.line,
                            "k8s_label_refused",
                            Category.TUTORIAL_PATTERN,
                            Severity.HIGH,
                            f"Kubernetes refuses {resource.address()}: the value of the label "
                            f'{name}, "{label.raw_value}", may hold at most 63 letters, digits, '
                            "`-`, `_` and `.`, and must start and end with a letter or a digit",
                        )
                    )
        return findings


def child_blocks(holder: Resource | NestedBlock, *path: str) -> list[NestedBlock]:
    """The blocks at the end of a path, such as template, then metadata."""
    holders: list[Resource | NestedBlock] = [holder]
    for block_type in path:
        holders = [block for h in holders for block in h.blocks if block.type == block_type]
    return [found for found in holders if isinstance(found, NestedBlock)]


def known_map(block: NestedBlock, argument: str) -> dict[str, str] | None:
    """A map whose keys and values are all known."""
    attribute = block.attributes.get(argument)
    if attribute is None or not attribute.is_literal or len(attribute.objects) != 1:
        return None
    return {name: a.raw_value for name, a in attribute.objects[0].attributes.items()}


def _selector_problem(spec: NestedBlock) -> tuple[int, str] | None:
    for selector in child_blocks(spec, "selector"):
        wanted = known_map(selector, "match_labels")
        for metadata in child_blocks(spec, "template", "metadata"):
            labels = known_map(metadata, "labels")
            if wanted is None or labels is None:
                continue
            for name, label in wanted.items():
                if labels.get(name) != label:
                    return selector.attributes["match_labels"].range.start.line, (
                        f'it selects the pods labelled {name} = "{label}", and its own template '
                        "does not have that label"
                    )
    return None


def _resources_problem(spec: NestedBlock) -> tuple[int, str] | None:
    for resources in child_blocks(spec, "template", "spec", "container", "resources"):
        requests, limits = known_map(resources, "requests"), known_map(resources, "limits")
        for name, requested in (requests or {}).items():
            limit = (limits or {}).get(name, "")
            wanted, allowed = _quantity(requested), _quantity(limit)
            if wanted is not None and allowed is not None and wanted > allowed:
                return resources.attributes["requests"].range.start.line, (
                    f"it requests {requested} of {name}, above its limit of {limit}"
                )
    return None


def _quantity(written: str) -> float | None:
    found = _QUANTITY_RE.fullmatch(written)
    return float(found.group(1)) * _QUANTITY_UNITS[found.group(2) or ""] if found else None


# --- Google Cloud ---------------------------------------------------------


class GoogleProjectPolicyOverwrittenRule:
    """`google_project_iam_policy`, which replaces every grant of a project."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return [
            finding(
                file_input,
                resource,
                resource.def_range.start.line,
                "google_project_policy_overwritten",
                Category.PERMISSIVE_IAM,
                Severity.MEDIUM,
                f"{resource.address()} replaces every grant of the project, those made elsewhere "
                "and those Google's own services need included — one missing line can lock "
                "everyone out; use google_project_iam_member to add grants",
            )
            for resource in managed(file_input, "google_project_iam_policy")
        ]


__all__ = [
    "FargateTaskRefusedRule",
    "GoogleProjectPolicyOverwrittenRule",
    "K8sWorkloadRefusedRule",
    "KmsKeyPolicyLockoutRule",
    "LambdaVpcPermissionMissingRule",
    "S3ObjectActionOnBucketArnRule",
    "referenced_resource",
]
