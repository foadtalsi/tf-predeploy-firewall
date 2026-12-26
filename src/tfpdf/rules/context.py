"""Adjust a finding's severity to the context the resource gives it.

A rule judges one setting. The same setting is a different risk depending on what surrounds it:
0.0.0.0/0 on port 443 of a load balancer is how a public website works, and on port 22 it is
an SSH server on the internet. These adjustments read that surrounding configuration and move
the severity, and every moved finding says why at the end of its message, so a reviewer never
has to guess where a severity came from.

Path-based adjustments (non-production and production directories) live in
`tfpdf.cli.pathcontext`, because they depend on the scanner configuration.
"""

from __future__ import annotations

import re

from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Finding, Severity

#: Rules reporting a firewall or security group that admits the whole internet.
OPEN_INGRESS_RULES = frozenset(
    {
        "open_cidr",
        "open_cidr_in_block",
        "open_ipv6_cidr",
        "open_ipv6_cidr_in_block",
        "open_source_ranges",
    }
)

#: Ports serving a public website or API. Exposing only these to the internet is the normal
#: shape of a public endpoint, not an accident.
WEB_PORTS = frozenset({80, 443})

#: Remote administration and data store ports. An internet-facing one is how most breaches of
#: cloud infrastructure start: brute force on SSH or RDP, or a database answering anyone.
SENSITIVE_PORTS: dict[int, str] = {
    20: "FTP",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "Windows RPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker API",
    2376: "Docker API",
    2379: "etcd",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5984: "CouchDB",
    6379: "Redis",
    6443: "Kubernetes API",
    9042: "Cassandra",
    9200: "Elasticsearch",
    10250: "kubelet",
    11211: "Memcached",
    27017: "MongoDB",
}

#: Arguments through which the provider itself refuses to delete the resource.
DELETION_PROTECTION_ARGUMENTS = (
    "deletion_protection",
    "deletion_protection_enabled",
    "termination_protection",
    "disable_api_termination",
)

_SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def raise_one_level(severity: Severity) -> Severity:
    """Return the next severity up, staying at critical."""
    index = _SEVERITY_ORDER.index(severity)
    return _SEVERITY_ORDER[min(index + 1, len(_SEVERITY_ORDER) - 1)]


def set_severity(finding: Finding, severity: Severity, reason: str) -> None:
    """Move a finding's severity and record why at the end of its message."""
    if finding.severity == severity:
        return
    finding.message = f"{finding.message} [severity {finding.severity} → {severity}: {reason}]"
    finding.severity = severity


def adjust_for_resource_context(
    findings: list[Finding], resources_by_key: dict[tuple[str, str], Resource]
) -> None:
    """Adjust open-ingress findings by the ports they open, and missing_lifecycle findings
    on resources the provider already protects from deletion."""
    for finding in findings:
        resource = resources_by_key.get((finding.file, finding.resource))
        if resource is None:
            continue
        if finding.rule_name in OPEN_INGRESS_RULES:
            _adjust_open_ingress(finding, resource)
        elif finding.rule_name == "missing_lifecycle":
            _adjust_missing_lifecycle(finding, resource)


#: Load balancer types that carry `security_groups` and an `internal` switch.
LOAD_BALANCER_TYPES = frozenset({"aws_lb", "aws_alb", "aws_elb"})

#: Rule resources that name the security group they add a rule to.
_SECURITY_GROUP_RULE_TYPES = frozenset(
    {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
)
_SECURITY_GROUP_REFERENCE_RE = re.compile(r"\baws_security_group\.([a-zA-Z0-9_-]+)\b")


def drop_web_ingress_of_public_load_balancers(
    findings: list[Finding],
    resources_by_key: dict[tuple[str, str], Resource],
    module_resources_by_file: dict[str, tuple[list[Resource], dict[str, bytes]]],
) -> list[Finding]:
    """Drop open-ingress findings that only open port 80 or 443 on a security group attached to
    an internet-facing load balancer.

    Admitting the whole internet on the web ports is the purpose of a public load balancer, not a
    copy-paste accident. Every other port, and the same ports on a group no public load balancer
    uses, stays reported.
    """
    kept: list[Finding] = []
    for finding in findings:
        resource = resources_by_key.get((finding.file, finding.resource))
        module = module_resources_by_file.get(finding.file)
        if (
            finding.rule_name in OPEN_INGRESS_RULES
            and resource is not None
            and module is not None
            and _opens_only_a_web_port(resource, finding.line)
        ):
            group_name = _security_group_name(resource, module[1])
            if group_name and _is_attached_to_public_load_balancer(group_name, *module):
                continue
        kept.append(finding)
    return kept


def drop_network_acls_left_open(
    findings: list[Finding], resources_by_key: dict[tuple[str, str], Resource]
) -> list[Finding]:
    """Drop open-ingress findings on a network ACL entry that admits all traffic.

    AWS creates network ACLs that way and leaves the filtering to security groups. An ACL does not
    remember connections, so closing it also stops the answers to what the subnet asks for. An
    entry that opens one port, such as SSH, stays reported.
    """
    return [
        finding
        for finding in findings
        if finding.rule_name not in OPEN_INGRESS_RULES
        or not _is_acl_entry_for_all_traffic(
            resources_by_key.get((finding.file, finding.resource)), finding.line
        )
    ]


def _is_acl_entry_for_all_traffic(resource: Resource | None, line: int) -> bool:
    if resource is None or resource.type != "aws_network_acl":
        return False
    return any(
        _aws_port_range(block.attributes, "protocol") == "all"
        for block in resource.blocks
        if block.type == "ingress" and _block_has_attribute_on_line(block, line)
    )


def _opens_only_a_web_port(resource: Resource, line: int) -> bool:
    ports = exposed_ports(resource, line)
    return isinstance(ports, tuple) and ports[0] == ports[1] and ports[0] in WEB_PORTS


def _source_text(sources: dict[str, bytes], resource: Resource, attribute: Attribute) -> str:
    raw = sources.get(resource.file, b"")
    start, end = attribute.range.start.byte, attribute.range.end.byte
    if raw and 0 <= start < end <= len(raw):
        return raw[start:end].decode("utf-8", errors="replace")
    return attribute.raw_value


def _security_group_name(resource: Resource, sources: dict[str, bytes]) -> str:
    """Return the local name of the aws_security_group a finding's resource opens."""
    if resource.type == "aws_security_group":
        return resource.name
    if resource.type in _SECURITY_GROUP_RULE_TYPES:
        attribute = resource.attributes.get("security_group_id")
        if attribute is not None:
            match = _SECURITY_GROUP_REFERENCE_RE.search(_source_text(sources, resource, attribute))
            if match:
                return match.group(1)
    return ""


def _is_attached_to_public_load_balancer(
    group_name: str, resources: list[Resource], sources: dict[str, bytes]
) -> bool:
    for resource in resources:
        if resource.kind is not Kind.RESOURCE or resource.type not in LOAD_BALANCER_TYPES:
            continue
        internal = resource.attributes.get("internal")
        # Absent means internet-facing, the provider default. An expression that does not
        # resolve might make it internal, and an internal balancer has no reason to admit
        # 0.0.0.0/0, so it is not taken as public.
        if internal is not None and not (internal.is_literal and internal.raw_value == "false"):
            continue
        groups = resource.attributes.get("security_groups")
        if groups is None:
            continue
        referenced = _SECURITY_GROUP_REFERENCE_RE.findall(_source_text(sources, resource, groups))
        if group_name in referenced:
            return True
    return False


def _adjust_open_ingress(finding: Finding, resource: Resource) -> None:
    ports = exposed_ports(resource, finding.line)
    if ports is None:
        return
    if ports == "icmp":
        set_severity(finding, Severity.LOW, "only ICMP is allowed, no port is open")
        return
    if isinstance(ports, str):
        set_severity(finding, Severity.CRITICAL, "every port is open to the internet")
        return
    low, high = ports
    exposed_sensitive = [
        f"{port} ({service})" for port, service in SENSITIVE_PORTS.items() if low <= port <= high
    ]
    if exposed_sensitive:
        shown = ", ".join(exposed_sensitive[:4])
        if len(exposed_sensitive) > 4:
            shown += f" and {len(exposed_sensitive) - 4} more"
        set_severity(
            finding,
            Severity.CRITICAL,
            "administration or database port open to the internet: " + shown,
        )
    elif low == high and low in WEB_PORTS:
        set_severity(finding, Severity.MEDIUM, f"only web port {low} is open")


def exposed_ports(resource: Resource, line: int) -> tuple[int, int] | str | None:
    """Return the port range a finding's rule opens: (from, to), "all", "icmp" when the rule
    allows only ICMP, or None when the ports are not written as literals or the resource type is
    not one this module reads.

    `line` is the finding's line, which picks the ingress block of an aws_security_group.
    """
    if resource.type == "aws_security_group":
        # `ingress = [{ ... }]` is the same rule written as an object, and one `dynamic` block
        # generates several rules on one line: the most serious of them counts.
        attribute = resource.attributes.get("ingress")
        written = [*resource.blocks, *(attribute.objects if attribute is not None else ())]
        opened = [
            _aws_port_range(block.attributes, "protocol")
            for block in written
            if block.type == "ingress" and _block_has_attribute_on_line(block, line)
        ]
        return max(opened, key=_seriousness, default=None)
    if resource.type == "aws_security_group_rule":
        return _aws_port_range(resource.attributes, "protocol")
    if resource.type == "aws_vpc_security_group_ingress_rule":
        return _aws_port_range(resource.attributes, "ip_protocol")
    if resource.type == "google_compute_firewall":
        return _google_port_range(resource)
    return None


def _block_has_attribute_on_line(block: NestedBlock, line: int) -> bool:
    """Whether the block holds the reported argument. A known source that does not open to
    everyone was not what got reported."""
    return any(
        attribute.range.start.line == line
        and not (attribute.is_literal and "/0" not in attribute.raw_value and attribute.elements)
        for attribute in block.attributes.values()
    )


def _seriousness(ports: tuple[int, int] | str | None) -> int:
    """Order port ranges from the least to the most serious to open to everyone. Unknown ports
    come after web ports: calling them harmless would be a guess."""
    if ports == "icmp":
        return 0
    if isinstance(ports, tuple) and ports[0] == ports[1] and ports[0] in WEB_PORTS:
        return 1
    if ports is None:
        return 2
    if isinstance(ports, tuple) and not any(
        ports[0] <= port <= ports[1] for port in SENSITIVE_PORTS
    ):
        return 3
    return 4 if isinstance(ports, tuple) else 5


def _literal_int(attribute: Attribute | None) -> int | None:
    if attribute is None or not attribute.is_literal:
        return None
    try:
        return int(attribute.raw_value)
    except ValueError:
        return None


def _aws_port_range(
    attributes: dict[str, Attribute], protocol_argument: str
) -> tuple[int, int] | str | None:
    """Read from_port, to_port and the protocol of an AWS security group rule."""
    protocol = attributes.get(protocol_argument)
    if protocol is not None and protocol.is_literal and protocol.raw_value in ("-1", "all"):
        return "all"
    if protocol is not None and protocol.is_literal and protocol.raw_value in ("icmp", "icmpv6"):
        return "icmp"
    from_port = _literal_int(attributes.get("from_port"))
    to_port = _literal_int(attributes.get("to_port"))
    if from_port is None or to_port is None:
        return None
    if from_port <= 0 and to_port >= 65535:
        return "all"
    return (from_port, to_port)


def _google_port_range(resource: Resource) -> tuple[int, int] | str | None:
    """Read the `allow` blocks of a google_compute_firewall into one covering range.

    A block without `ports`, or with protocol "all", opens every port. Several ports collapse
    to the smallest range covering them, which can only make a sensitive port more visible.
    """
    covered: list[int] = []
    carries_ports = False
    allow_blocks = [block for block in resource.blocks if block.type == "allow"]
    if not allow_blocks:
        return None
    for block in allow_blocks:
        protocol = block.attributes.get("protocol")
        if protocol is None or not protocol.is_literal:
            return None
        if protocol.raw_value == "all":
            return "all"
        if protocol.raw_value not in ("tcp", "udp", "sctp"):
            continue  # ICMP and the like carry no port
        carries_ports = True
        ports = block.attributes.get("ports")
        if ports is None:
            return "all"
        if not ports.is_literal:
            return None
        for entry in _list_items(ports.raw_value):
            low_text, _, high_text = entry.partition("-")
            try:
                covered.append(int(low_text))
                covered.append(int(high_text or low_text))
            except ValueError:
                return None
    if not carries_ports:
        return "icmp" if all(_is_icmp(block) for block in allow_blocks) else None
    if not covered:
        return None
    low, high = min(covered), max(covered)
    if low <= 0 and high >= 65535:
        return "all"
    return (low, high)


def _is_icmp(block: NestedBlock) -> bool:
    protocol = block.attributes.get("protocol")
    return protocol is not None and protocol.is_literal and protocol.raw_value in ("icmp", "58")


def _list_items(raw_value: str) -> list[str]:
    """Split a rendered literal list such as `["22", "80-443"]` into its items."""
    stripped = raw_value.strip().strip("[]")
    return [item.strip().strip('"') for item in stripped.split(",") if item.strip().strip('"')]


#: Values of a deletion protection argument that switch the protection on.
_PROTECTION_ON_VALUES = frozenset({"true", "ACTIVE", "ENABLED"})


def _adjust_missing_lifecycle(finding: Finding, resource: Resource) -> None:
    for argument in DELETION_PROTECTION_ARGUMENTS:
        attribute = resource.attributes.get(argument)
        if attribute is None:
            continue
        if attribute.is_literal and attribute.raw_value in _PROTECTION_ON_VALUES:
            set_severity(
                finding,
                Severity.LOW,
                f"{argument} = {attribute.raw_value} already makes the provider refuse to delete it",
            )
            return
        if not attribute.is_literal:
            # Written as an expression, such as `local.is_prod`: someone decided per environment
            # whether the provider refuses the deletion, which prevent_destroy cannot do.
            set_severity(
                finding,
                Severity.LOW,
                f"{argument} is set per environment by an expression, which prevent_destroy "
                "cannot express",
            )
            return
