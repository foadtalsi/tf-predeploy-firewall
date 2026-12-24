"""`--provider-upgrade`: report what another version of a provider breaks in the repository."""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

from .._httpjson import HTTPError
from ..diff import all_terraform_files
from ..licensing import DEFAULT_API_BASE, LicensingError
from ..licensing.providerversions import available_versions, fetch_version, record_upgrade
from ..providerversion import parse_version
from ..schema import PackError
from ..schema.loader import REGISTRY_NAMESPACE, parse_pack
from ..upgrade import Impact, ProviderSchema, UpgradeReport, check_upgrade
from .pipeline import _wants_markdown_on_stdout
from .providers import FETCHABLE_PROVIDERS

#: How many places the dashboard receives. The printed report lists them all.
MAX_IMPACTS_SENT = 500

_REQUEST = re.compile(r"(?P<provider>[a-z][a-z0-9-]*)(?:@v?(?P<version>\d+(?:\.\d+){0,2}))?")


class ProviderUpgradeError(RuntimeError):
    """The check could not run."""


def run_provider_upgrade(arguments: argparse.Namespace) -> int:
    """Print the report and send it to the dashboard. Return 1 when something breaks."""
    if not arguments.license_key:
        raise ProviderUpgradeError(
            "--provider-upgrade needs a license key (--license-key or TFPDF_LICENSE_KEY), "
            "and cannot run offline with --pack-file"
        )
    api_base = arguments.license_api_base or DEFAULT_API_BASE
    report = _checked(arguments, api_base)

    if arguments.format == "json":
        print(json.dumps(as_document(report), indent=2))
    elif _wants_markdown_on_stdout(arguments.format):
        print(render_markdown(report))
    else:
        print(render_text(report))

    if not arguments.repo_name:
        _warn("this repository has no name: the result was not sent to the dashboard")
    else:
        document = as_document(report)
        document["repo_full_name"] = arguments.repo_name
        document["impacts"] = document["impacts"][:MAX_IMPACTS_SENT]
        try:
            record_upgrade(api_base, arguments.license_key, document)
        except (HTTPError, LicensingError) as error:
            _warn(f"the result was not sent to the dashboard: {error}")
    return 1 if report.breaking else 0


def _warn(message: str) -> None:
    print("tf-predeploy-firewall: " + message, file=sys.stderr)


def _checked(arguments: argparse.Namespace, api_base: str) -> UpgradeReport:
    request = _REQUEST.fullmatch(arguments.provider_upgrade.strip())
    if request is None or request["provider"] not in FETCHABLE_PROVIDERS:
        raise ProviderUpgradeError(
            f"--provider-upgrade {arguments.provider_upgrade!r}: write a provider among "
            f"{', '.join(sorted(FETCHABLE_PROVIDERS))}, alone or with a version, such as aws@6"
        )
    provider = request["provider"]
    try:
        published = available_versions(api_base, arguments.license_key, provider)
        versions = sorted(published, key=parse_version)
        target_version = _latest_matching(versions, request["version"] or "")
        if target_version is None:
            raise ProviderUpgradeError(
                f"no schema of {provider} {request['version'] or ''} is available. Available "
                f"versions: {', '.join(versions) or 'none'}"
            )
        target_major = parse_version(target_version)[0]
        needed = [target_version] + [
            version for version in versions if parse_version(version)[0] < target_major
        ]
        schemas = {
            version: _schema(
                provider,
                version,
                fetch_version(
                    api_base, arguments.license_key, provider, version, published[version]
                ),
            )
            for version in needed
        }
        target = schemas.pop(target_version)
        files = all_terraform_files(arguments.repo_dir)
        return check_upgrade(files, arguments.repo_dir, target, schemas)
    except (HTTPError, LicensingError, PackError, OSError) as error:
        raise ProviderUpgradeError(f"the upgrade check could not run: {error}") from error


def _schema(provider: str, version: str, content: bytes) -> ProviderSchema:
    schema = ProviderSchema(parse_pack(content))
    if (schema.provider, schema.version) != (provider, version):
        raise LicensingError(
            f"asked for {provider} {version}, received {schema.provider} {schema.version}"
        )
    return schema


def _latest_matching(versions: list[str], wanted: str) -> str | None:
    """The latest version starting with the one asked for: 6 matches 6.75.0, not 60.0.0."""
    prefix = parse_version(wanted) if wanted else ()
    matching = [version for version in versions if parse_version(version)[: len(prefix)] == prefix]
    return matching[-1] if matching else None


# --- the report ------------------------------------------------------------


def as_document(report: UpgradeReport) -> dict[str, Any]:
    return {
        "provider": report.provider,
        "target_version": report.target_version,
        "current_versions": report.current_versions,
        "resources_checked": report.resources_checked,
        "breaking_count": len(report.breaking),
        "recreating_count": len(report.recreating),
        "impacts": [
            {
                "kind": impact.kind,
                "breaks": impact.breaks,
                "file": impact.file,
                "line": impact.line,
                "resource": impact.resource,
                "message": impact.message,
            }
            for impact in report.impacts
        ],
        "constraints_to_change": [
            {"file": file, "constraint": constraint} for file, constraint in report.pins_to_change
        ],
        "unread_files": report.unread_files,
        "external_modules": [
            {"module": module, "source": source} for module, source in report.external_modules
        ],
        "limits": report.limits,
    }


def _headline(report: UpgradeReport) -> str:
    if not report.resources_checked:
        if report.unread_files:
            return f"No {report.provider} block could be checked."
        return f"No {report.provider} block was found in this repository."
    count = len(report.breaking)
    checked = f"{report.resources_checked} {report.provider} block(s) checked"
    if not count:
        return f"Nothing found that {report.target_version} refuses. {checked}."
    return f"{count} place(s) to change before moving to {report.target_version}. {checked}."


def _title(report: UpgradeReport) -> str:
    current = " and ".join(report.current_versions)
    compared = f", compared with {current}" if current else ""
    return f"{report.provider} {report.target_version}{compared}"


def _sections(report: UpgradeReport) -> list[tuple[str, list[str]]]:
    """The parts of the report after its headline, without the empty ones."""

    def places(impacts: list[Impact]) -> list[str]:
        return [
            f"{impact.file}:{impact.line} {impact.resource}: {impact.message}" for impact in impacts
        ]

    sections = [
        ("To change before the upgrade", places(report.breaking)),
        ("Recreated if you change them after the upgrade", places(report.recreating)),
        (
            "Version constraints that refuse the new version",
            [f'{file}: "{constraint}"' for file, constraint in report.pins_to_change],
        ),
        ("Files that could not be read, NOT checked", report.unread_files),
        (
            "Modules whose code is outside this repository, NOT checked",
            [f"{module} ({source})" for module, source in report.external_modules],
        ),
        ("What this report cannot tell", report.limits),
    ]
    return [(title, lines) for title, lines in sections if lines]


def _documentation(report: UpgradeReport) -> str:
    namespace = REGISTRY_NAMESPACE.get(report.provider, "hashicorp")
    return (
        f"https://registry.terraform.io/providers/{namespace}/{report.provider}/"
        f"{report.target_version}/docs"
    )


def render_text(report: UpgradeReport) -> str:
    lines = [_title(report), _headline(report)]
    for title, entries in _sections(report):
        lines += ["", title, *(f"  {_one_line(entry)}" for entry in entries)]
    return "\n".join([*lines, "", _documentation(report)])


def render_markdown(report: UpgradeReport) -> str:
    lines = [f"## Provider upgrade: {_title(report)}", "", f"**{_headline(report)}**"]
    for title, entries in _sections(report):
        lines += ["", f"### {title}", "", *(f"- {_in_markdown(entry)}" for entry in entries)]
    return "\n".join([*lines, "", f"[Provider documentation]({_documentation(report)})"])


def _one_line(text: str) -> str:
    """File and resource names come from the repository: keep them from adding lines or terminal
    sequences to the report."""
    return "".join(character if character.isprintable() else "?" for character in text)


def _in_markdown(text: str) -> str:
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", _one_line(text))
