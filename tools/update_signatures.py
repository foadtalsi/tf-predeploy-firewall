"""Refresh the argument and output names of data sources, provider blocks and registry modules.

The schema packs cover resources. This script writes what else a configuration calls by name:

- `src/tfpdf/schema/data_sources/<provider>.json.gz`: the arguments and attributes of every data
  source and of the `provider` block, from `terraform providers schema -json`;
- `src/tfpdf/schema/registry_modules/modules.json.gz`: the inputs and outputs of the most used
  modules of the public registry, for the last release of each major version;
- `src/tfpdf/schema/identifiers/azurerm.json.gz`: what the `id` of each Azure resource names.

Run it before a release, with Terraform installed:

    python tools/update_signatures.py [--answers DIRECTORY] [--azure-documentation DIRECTORY]

A provider's schema does not say which values an argument accepts. `--answers` gives a directory of
`<provider>.json.gz` files that do, collected by giving wrong values to `terraform validate`. Without
it, only the kind of each argument is written.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from tfpdf.schema.arguments import describe
from tfpdf.schema.signatures import azure_identifier

SCHEMA = Path(__file__).resolve().parent.parent / "src" / "tfpdf" / "schema"
REGISTRY = "https://registry.terraform.io/v1/modules"

PROVIDERS = {
    "aws": "hashicorp/aws",
    "azurerm": "hashicorp/azurerm",
    "cloudflare": "cloudflare/cloudflare",
    "google": "hashicorp/google",
    "google-beta": "hashicorp/google-beta",
    "helm": "hashicorp/helm",
    "kubernetes": "hashicorp/kubernetes",
    # Terraform's own: terraform_data and terraform_remote_state.
    "terraform": "terraform.io/builtin/terraform",
    **{
        name: f"hashicorp/{name}"
        for name in (
            *("archive", "azuread", "cloudinit", "external", "http"),
            *("local", "null", "random", "time", "tls"),
        )
    },
}
NAMESPACES = ("terraform-aws-modules", "terraform-google-modules", "Azure", "cloudposse")
#: Modules downloaded less than this are left out, to keep the file small.
FEWEST_DOWNLOADS = 1_000_000


def _write(path: Path, document: dict[str, Any]) -> None:
    content = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    # Without a timestamp, unchanged content gives an unchanged file.
    path.write_bytes(gzip.compress(content, 9, mtime=0))
    entries = len(document.get("resources", document))
    print(f"{path.name}: {entries} entries, {path.stat().st_size // 1024} KiB")


# --- data sources and provider blocks --------------------------------------


def _names_by_path(block: dict[str, Any], path: str = "") -> dict[str, list[str]]:
    """The argument names of a block and of each block inside it, by dotted path."""
    attributes = block.get("attributes", {})
    nested = {name: held["block"] for name, held in block.get("block_types", {}).items()}
    nested |= {
        name: attribute["nested_type"]
        for name, attribute in attributes.items()
        if "nested_type" in attribute
    }
    names = {path: sorted({*attributes, *nested})}
    for name, held in nested.items():
        names |= _names_by_path(held, f"{path}.{name}" if path else name)
    return names


def _provider_schema(source: str) -> tuple[str, dict[str, Any]]:
    """The latest version of a provider and its schema, read with Terraform."""
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "main.tf").write_text(
            f'terraform {{\n  required_providers {{\n    p = {{ source = "{source}" }}\n  }}\n}}\n'
        )
        subprocess.run(
            ["terraform", "init", "-backend=false"], cwd=directory, check=True, capture_output=True
        )
        schema = subprocess.run(
            ["terraform", "providers", "schema", "-json"],
            cwd=directory,
            check=True,
            capture_output=True,
        ).stdout
        versions = json.loads(
            subprocess.run(
                ["terraform", "version", "-json"], cwd=directory, check=True, capture_output=True
            ).stdout
        )["provider_selections"]
    return next(iter(versions.values()), ""), next(
        iter(json.loads(schema)["provider_schemas"].values())
    )


def _answers_of(directory: Path | None, provider: str, version: str) -> dict[str, Any]:
    """The answers about the data sources of a provider. Those of another version may refuse a new
    value."""
    path = directory / f"{provider}.json.gz" if directory is not None else None
    if path is None or not path.exists():
        return {}
    document = json.loads(gzip.decompress(path.read_bytes()))
    if document["provider_version"] != version:
        sys.exit(f"{path} describes {document['provider_version']}, and the latest is {version}")
    answers = document["data"]
    assert isinstance(answers, dict)
    return answers


def update_data_sources(answers_directory: Path | None) -> None:
    for provider, source in PROVIDERS.items():
        version, schema = _provider_schema(source)
        answers = _answers_of(answers_directory, provider, version)
        provider_block = schema.get("provider", {}).get("block", {})
        data_sources = schema.get("data_source_schemas", {})
        _write(
            SCHEMA / "data_sources" / f"{provider}.json.gz",
            {
                "provider": provider,
                "provider_version": version,
                "provider_block": _names_by_path(provider_block) if provider_block else {},
                "provider_arguments": describe(provider_block) if provider_block else {},
                "resource_types": sorted(schema.get("resource_schemas", {})),
                "resources": {
                    name: _names_by_path(data_source["block"])
                    for name, data_source in data_sources.items()
                },
                "arguments": {
                    name: describe(data_source["block"], answers.get(name))
                    for name, data_source in data_sources.items()
                },
            },
        )


# --- identifiers ------------------------------------------------------------


def update_azure_identifiers(documentation: Path) -> None:
    """What the `id` of each Azure resource type names, read from the example of its import.

    `documentation` is `website/docs/r` in a checkout of the provider's repository.
    """
    identifiers = {}
    for page in sorted(documentation.glob("*.markdown")):
        type_ = "azurerm_" + page.name.partition(".")[0]
        example = re.search(
            rf"terraform import [^\n]*{type_}\.\S+\s+[\"']?(/subscriptions/[^\s\"'`|]+)",
            page.read_text(encoding="utf-8"),
        )
        if example:
            identifiers[type_] = azure_identifier(example[1])
    if len(identifiers) < 900:
        sys.exit(f"only {len(identifiers)} identifiers were found; nothing was written")
    _write(SCHEMA / "identifiers" / "azurerm.json.gz", identifiers)


# --- registry modules -------------------------------------------------------


def _read_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=60) as response:
        document = json.load(response)
    assert isinstance(document, dict)
    return document


def _popular_modules(namespace: str) -> list[str]:
    listed: list[str] = []
    offset: int | None = 0
    while offset is not None:
        page = _read_json(f"{REGISTRY}/{namespace}?limit=100&offset={offset}")
        listed += [
            f"{module['namespace']}/{module['name']}/{module['provider']}"
            for module in page["modules"]
            if module["downloads"] >= FEWEST_DOWNLOADS
        ]
        offset = page["meta"].get("next_offset")
    return listed


def _last_release_of_each_major(module: str) -> list[str]:
    versions = _read_json(f"{REGISTRY}/{module}/versions")["modules"][0]["versions"]
    latest: dict[int, tuple[int, ...]] = {}
    for entry in versions:
        parts = entry["version"].split(".")
        if not all(part.isdigit() for part in parts):
            continue
        version = tuple(int(part) for part in parts)
        # Before 1.0, any release may rename an input.
        if version[0] >= 1:
            latest[version[0]] = max(version, latest.get(version[0], version))
    return [".".join(map(str, version)) for version in latest.values()]


def _signatures(module: str) -> dict[str, dict[str, Any]]:
    """The inputs and outputs of a module and of its submodules, by source address and major."""
    signatures: dict[str, dict[str, Any]] = {}
    for version in _last_release_of_each_major(module):
        release = _read_json(f"{REGISTRY}/{module}/{version}")
        for part in [release["root"], *release["submodules"]]:
            if not part["inputs"] and not part["outputs"]:
                continue
            address = f"{module}//{part['path']}" if part["path"] else module
            signatures.setdefault(address, {})[version.partition(".")[0]] = {
                "version": version,
                "inputs": sorted(item["name"] for item in part["inputs"]),
                "required": sorted(item["name"] for item in part["inputs"] if item["required"]),
                "outputs": sorted(item["name"] for item in part["outputs"]),
            }
    return signatures


def update_registry_modules() -> None:
    modules = [module for namespace in NAMESPACES for module in _popular_modules(namespace)]
    merged: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for signatures in pool.map(_signatures, modules):
            merged |= signatures
    if len(merged) < 100:
        sys.exit(f"only {len(merged)} modules were downloaded; nothing was written")
    _write(SCHEMA / "registry_modules" / "modules.json.gz", {"resources": merged})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Refresh the names a configuration calls.")
    parser.add_argument("--answers", type=Path, help="what each provider accepts")
    parser.add_argument(
        "--azure-documentation",
        type=Path,
        help="website/docs/r of the Azure provider; the identifiers are kept as they are without it",
    )
    arguments = parser.parse_args()
    if arguments.azure_documentation:
        update_azure_identifiers(arguments.azure_documentation)
    update_data_sources(arguments.answers)
    update_registry_modules()
