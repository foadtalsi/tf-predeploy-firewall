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

from ..parser import Attribute, NestedBlock, Resource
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
        for block in resource.blocks:
            if block.type == "ingress" and _block_has_attribute_on_line(block, line):
                return _aws_port_range(block.attributes, "protocol")
        return None
    if resource.type == "aws_security_group_rule":
        return _aws_port_range(resource.attributes, "protocol")
    if resource.type == "aws_vpc_security_group_ingress_rule":
        return _aws_port_range(resource.attributes, "ip_protocol")
    if resource.type == "google_compute_firewall":
        return _google_port_range(resource)
    return None


def _block_has_attribute_on_line(block: NestedBlock, line: int) -> bool:
    return any(attribute.range.start.line == line for attribute in block.attributes.values())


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

#: Log groups keeping their events this many days or fewer hold nothing a team relies on for
#: long: losing one loses at most a month of logs, which the retention would drop anyway.
SHORT_LOG_RETENTION_DAYS = 30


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
    if resource.type == "aws_sqs_queue":
        set_severity(
            finding,
            Severity.LOW,
            "a queue holds messages for 14 days at most, and is recreated empty by the next apply",
        )
        return
    if resource.type == "aws_cloudwatch_log_group":
        retention = _literal_int(resource.attributes.get("retention_in_days"))
        if retention is not None and 0 < retention <= SHORT_LOG_RETENTION_DAYS:
            set_severity(
                finding,
                Severity.LOW,
                f"its events are kept {retention} days, so a deletion loses at most that much",
            )
