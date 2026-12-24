"""Run the scanners on the Terraform test cases published by the KICS project.

The cases are downloaded from GitHub at a fixed commit, so anyone gets the same files.
Every case is one directory. The cases are spread over a few trees, and each tool scans
each tree once, the way it scans a repository. The findings are kept in findings.json.

    python benchmarks/public/run.py              # every tool
    python benchmarks/public/run.py scanner      # only this scanner
"""

import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKDIR = HERE / "workdir"
KICS = WORKDIR / "kics"
TREES = WORKDIR / "trees"

KICS_REPOSITORY = "https://github.com/Checkmarx/kics"
KICS_COMMIT = "535abc54eb2aa5e09b2800e0a008b10e2bf2296b"
PROVIDERS = ("aws", "azure", "gcp", "kubernetes")
TREE_COUNT = 24
PARALLEL_SCANS = 6

# TFPDF_SCANNER points at another build of the scanner, such as a branch under test.
SCANNER = os.environ.get(
    "TFPDF_SCANNER", str(HERE.parent.parent / ".venv/bin/tf-predeploy-firewall")
)
CHECKOV = os.environ.get("CHECKOV", "checkov")
TRIVY = os.environ.get("TRIVY", "trivy")


def download_kics():
    if not KICS.exists():
        git = ["git", "-C", str(KICS)]
        KICS.mkdir(parents=True)
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "remote", "add", "origin", KICS_REPOSITORY], check=True)
        subprocess.run([*git, "sparse-checkout", "set", "assets/queries/terraform"], check=True)
        subprocess.run(
            [*git, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", KICS_COMMIT],
            check=True,
        )
        subprocess.run([*git, "checkout", "-q", "FETCH_HEAD"], check=True)


def read_labels(test_directory, entry):
    """The resources KICS expects to be reported in one positive file or directory."""
    if entry.is_dir():
        expected = json.loads((entry / "positive_expected_result.json").read_text())
    else:
        expected = json.loads((test_directory / "positive_expected_result.json").read_text())
        expected = [item for item in expected if item.get("fileName") in (None, entry.name)]
    return [
        {
            "file": item.get("fileName") or entry.name,
            "line": item["line"],
            "resource": f"{item.get('resourceType')}.{item.get('resourceName')}",
        }
        for item in expected
    ]


def build_cases():
    """Copy every positive and negative example into its own directory, with a neutral name."""
    shutil.rmtree(TREES, ignore_errors=True)
    cases = []
    for provider in PROVIDERS:
        for query_directory in sorted((KICS / "assets/queries/terraform" / provider).iterdir()):
            metadata_file = query_directory / "metadata.json"
            if not metadata_file.exists():
                continue
            metadata = json.loads(metadata_file.read_text())
            test_directory = query_directory / "test"
            for entry in sorted(test_directory.iterdir()):
                kind = re.match(r"positive|negative", entry.name)
                if not kind or not (entry.is_dir() or entry.suffix == ".tf"):
                    continue
                labels = read_labels(test_directory, entry) if kind[0] == "positive" else []
                if kind[0] == "positive" and not labels:
                    continue
                number = len(cases)
                path = f"tree{number % TREE_COUNT:02}/c{number:04}"
                target = TREES / path
                target.mkdir(parents=True)
                for source in sorted(entry.iterdir()) if entry.is_dir() else [entry]:
                    if source.suffix != ".json":
                        shutil.copy(source, target / source.name)
                cases.append(
                    {
                        "path": path,
                        "query": f"{provider}/{query_directory.name}",
                        "query_id": metadata["id"],
                        "title": metadata["queryName"],
                        "category": metadata["category"],
                        "severity": metadata["severity"],
                        "example": entry.name,
                        "kind": kind[0],
                        "labels": labels,
                    }
                )
    return cases


def run(command):
    return subprocess.run(command, capture_output=True, text=True, timeout=900)


class ToolCrashed(Exception):
    """The tool printed no report."""


def parse_json(completed, command):
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError:
        raise ToolCrashed(f"{command}: {completed.stderr[-500:]}") from None


def run_scanner(tree):
    completed = run(
        [
            SCANNER,
            "--repo-dir",
            str(tree),
            "--full-repo-scan",
            "--license-key",
            "",
            "--format",
            "json",
        ]
    )
    for finding in parse_json(completed, SCANNER)["findings"]:
        yield (
            finding["file"],
            finding["rule"],
            finding["line"],
            finding["resource"],
            finding["message"],
        )


def run_checkov(tree):
    completed = run(
        [
            CHECKOV,
            "-d",
            str(tree),
            "--framework",
            "terraform",
            "secrets",
            "-o",
            "json",
            "--quiet",
            "--compact",
            "--skip-download",
        ]
    )
    reports = parse_json(completed, CHECKOV)
    for report in reports if isinstance(reports, list) else [reports]:
        for check in report.get("results", {}).get("failed_checks", []):
            line = check["file_line_range"][0]
            resource = check["resource"]
            yield (
                check["file_path"].lstrip("/"),
                check["check_id"],
                line,
                resource,
                check["check_name"],
            )


def run_trivy(tree):
    completed = run(
        [TRIVY, "fs", "--scanners", "misconfig,secret", "--format", "json", "--quiet", str(tree)]
    )
    for result in parse_json(completed, TRIVY).get("Results") or []:
        for item in result.get("Misconfigurations") or []:
            cause = item.get("CauseMetadata", {})
            line, resource = cause.get("StartLine"), cause.get("Resource")
            yield result["Target"], item["ID"], line, resource, item["Title"]
        for item in result.get("Secrets") or []:
            yield result["Target"], item["RuleID"], item["StartLine"], None, item["Title"]


TOOLS = {"scanner": run_scanner, "checkov": run_checkov, "trivy": run_trivy}


def tool_version(tool):
    command = {"scanner": SCANNER, "checkov": CHECKOV, "trivy": TRIVY}[tool]
    version = re.search(r"\d+\.\d+\.\d+", run([command, "--version"]).stdout)[0]
    if tool == "scanner" and not is_released(version):
        return f"{version} with unreleased changes"
    return version


def is_released(version):
    """Whether the rules in this checkout are the ones of this version. A version that has no tag
    yet is the one being released."""
    tag = f"v{version}"
    difference = subprocess.run(["git", "diff", "--quiet", tag, "--", "src"], cwd=HERE.parents[1])
    rules_differ = 1
    return difference.returncode != rules_differ


def scan_tree(tool, tree):
    """Scan one tree. When the tool crashes on it, scan its cases one by one instead, so a
    crash costs the tool the case that caused it and not the whole tree."""
    try:
        return list(TOOLS[tool](tree)), []
    except ToolCrashed:
        findings, crashed = [], []
        for case in sorted(tree.iterdir()):
            try:
                for file, *rest in TOOLS[tool](case):
                    findings.append((f"{case.name}/{file}", *rest))
            except ToolCrashed:
                crashed.append(f"{tree.name}/{case.name}")
        return findings, crashed


def scan_all_trees(tool):
    trees = sorted(TREES.iterdir())
    findings, titles, crashes = {}, {}, []
    with ThreadPoolExecutor(PARALLEL_SCANS) as executor:
        results = executor.map(lambda tree: scan_tree(tool, tree), trees)
        for tree, (tree_findings, crashed) in zip(trees, results, strict=True):
            crashes.extend(crashed)
            for file, rule, line, resource, title in tree_findings:
                case, _, name = file.partition("/")
                titles.setdefault(rule, title[:120])
                findings.setdefault(f"{tree.name}/{case}", []).append([rule, name, line, resource])
    return {
        "version": tool_version(tool),
        "crashed_cases": crashes,
        "titles": titles,
        "findings": findings,
    }


def main():
    download_kics()
    cases = build_cases()
    (WORKDIR / "cases.json").write_text(json.dumps(cases, indent=1))
    findings_file = WORKDIR / "findings.json"
    results = json.loads(findings_file.read_text()) if findings_file.exists() else {}
    for tool in sys.argv[1:] or TOOLS:
        results[tool] = scan_all_trees(tool)
        count = sum(len(found) for found in results[tool]["findings"].values())
        print(
            f"{tool} {results[tool]['version']}: {count} findings on {len(cases)} cases, "
            f"{len(results[tool]['crashed_cases'])} crashes",
            flush=True,
        )
        findings_file.write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
