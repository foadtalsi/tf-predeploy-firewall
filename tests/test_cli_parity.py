"""Compare the Python CLI with a historical Go scanner end to end.

Set TFPDF_GO_BINARY to a version-stamped oracle binary; see CONTRIBUTING.md
and .github/workflows/ci.yml for the pinned build command. Without a binary,
these tests skip. The former neighboring Go checkout is optional.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

GO_BINARY = os.environ.get("TFPDF_GO_BINARY", "")

pytestmark = pytest.mark.skipif(
    not GO_BINARY or not Path(GO_BINARY).exists(),
    reason="set TFPDF_GO_BINARY to a built Go scanner to run the CLI parity test",
)

_PY_ENTRY = [sys.executable, "-c", "from tfpdf.cli.main import run; run()"]

_HEAD_TF = """resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_db_instance" "prod" {
  identifier          = "prod-db"
  username            = "admin"
  password            = "SuperSecret123!"
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_security_group" "web" {
  name = "web-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "my-test-bucket"
  acll   = "private"
}

module "rds" {
  source = "terraform-aws-modules/rds/aws"
}
"""


def _git(dir_: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=dir_, capture_output=True, check=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Build a two-commit repository exercising each static rule family and variable-file checks."""
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@e.com")
    _git(tmp_path, "config", "user.name", "t")

    (tmp_path / "main.tf").write_text(
        'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
    )
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")

    (tmp_path / "main.tf").write_text(_HEAD_TF)
    (tmp_path / "terraform.tfvars").write_text('db_password = "hunter2-plaintext"\n')
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "head")
    return tmp_path


def _clean_env() -> dict[str, str]:
    """Remove ambient CI variables so neither scanner tries to publish comments.

    Contextual severity is turned off: it moves severities by ports, deletion protection and
    paths, a deliberate addition after the port that the Go oracle does not have. The Go
    binary ignores the variable.
    """
    environment = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GITHUB_", "GITLAB_", "CI_", "TFPDF_", "SCANNER_"))
    }
    environment["SCANNER_CONTEXTUAL_SEVERITY"] = "false"
    return environment


def _run(cmd: list[str], repo: Path, out_dir: Path, tag: str, *extra: str) -> int:
    proc = subprocess.run(
        [
            *cmd,
            "--repo-dir",
            str(repo),
            "--config",
            os.devnull,
            "--sarif-output",
            str(out_dir / f"{tag}.sarif.json"),
            "--codequality-output",
            str(out_dir / f"{tag}.cq.json"),
            *extra,
        ],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )
    (out_dir / f"{tag}.md").write_text(proc.stdout)
    (out_dir / f"{tag}.err").write_text(proc.stderr)
    return proc.returncode


@pytest.fixture
def both(repo: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("parity")
    args = ("--base-ref", "HEAD~1", "--head-ref", "HEAD")
    go_code = _run([GO_BINARY], repo, out, "go", *args)
    py_code = _run(_PY_ENTRY, repo, out, "py", *args)
    assert go_code == py_code, f"exit codes differ: go={go_code} py={py_code}"
    assert go_code == 1, "this fixture must block"
    return out


#: The provider version a pack stamps into every documentation link, and into the
#: line the scan prints on stderr.
#:
#: The oracle is a binary built from cf0bdd3, carrying the packs of its own era, so
#: refreshing a pack moves this number on the Python side alone. It says nothing
#: about a finding — same rule, same resource, same line, same wording — and
#: comparing it would make a pack refresh permanently impossible, which is the one
#: thing that must stay possible: a pack that stops following its provider reports
#: valid Terraform as hallucinated, at severity high, and blocks pull requests.
_DOC_URL_VERSION = re.compile(r"(registry\.terraform\.io/providers/[^/\s]+/[^/\s]+)/\d+\.\d+\.\d+/")
_PACK_BANNER_VERSION = re.compile(r"\b(aws|azurerm) \d+\.\d+\.\d+\b")


def _mask_pack_versions(payload: str) -> str:
    """Blank the provider version out of doc links and the stderr banner, nothing else."""
    masked = _DOC_URL_VERSION.sub(r"\1/<pack>/", payload)
    return _PACK_BANNER_VERSION.sub(r"\1 <pack>", masked)


#: Rules this scanner retired on purpose while the Go oracle still lists them.
#:
#: `cost_impact` was removed in a7d5552 together with the cost estimates. It was
#: the last rule, so removing it shifts no `ruleIndex`; if a retired rule were not
#: last, the results would stop matching and this comparison would fail, which is
#: the right outcome. Delete an entry if its rule comes back.
RETIRED_SARIF_RULES = frozenset({"cost_impact"})

#: Rules this scanner added after the port, which the Go oracle never listed. They are appended
#: after the inherited rules, so no earlier ruleIndex moves, and taken out of the Python output
#: before the comparison.
ADDED_SARIF_RULES = frozenset(
    {"incomplete_analysis", "unresolved_value", "hardening_missing", "recommended_setting"}
)


#: Findings of rules added after the port that the fixture above triggers, keyed by category,
#: file, line and a phrase of their message. The Go oracle never had these rules, so they are
#: taken out of the Python output before comparing; any other difference still fails.
ADDED_FIXTURE_FINDINGS = frozenset(
    {
        ("hardening_missing", "main.tf", 5, "does not enable IAM database authentication"),
        ("audit_disabled", "main.tf", 30, "has no server access logging"),
        ("unknown_attribute", "main.tf", 5, 'does not set "instance_class"'),
        ("missing_lifecycle", "main.tf", 5, "backup_retention_period is not set"),
        ("tutorial_pattern", "main.tf", 7, 'PostgreSQL reserves the user name "admin"'),
        ("unknown_attribute", "main.tf", 35, 'module.rds does not pass "identifier"'),
        ("missing_lifecycle", "main.tf", 35, "backup_retention_period is not set on module.rds"),
    }
)


def _added(category: str, path: str, line: int, text: str) -> bool:
    return category == "recommended_setting" or any(
        (category, path, line) == (added_category, added_path, added_line) and phrase in text
        for added_category, added_path, added_line, phrase in ADDED_FIXTURE_FINDINGS
    )


def _without_added_findings(artefact: str, payload: str) -> str:
    """The Python SARIF or Code Quality output without the findings of rules added after the
    port, re-encoded the way the scanner writes it (two-space indent, UTF-8 kept)."""
    if artefact == "sarif.json":
        document = json.loads(payload)
        for run in document["runs"]:
            run["results"] = [
                result
                for result in run["results"]
                if not _added(
                    result["ruleId"],
                    result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                    result["locations"][0]["physicalLocation"]["region"]["startLine"],
                    result["message"]["text"],
                )
            ]
        return json.dumps(document)
    if artefact == "cq.json":
        issues = [
            issue
            for issue in json.loads(payload)
            if not _added(
                issue["check_name"],
                issue["location"]["path"],
                issue["location"]["lines"]["begin"],
                issue["description"],
            )
        ]
        return json.dumps(issues, indent=2, ensure_ascii=False)
    return payload


#: Rules whose help text was rewritten after the port; see REWRITTEN_HELP in
#: test_report_parity. Their help is left out of the comparison.
REWRITTEN_HELP = frozenset(
    {
        "unknown_attribute",
        "tutorial_pattern",
        "permissive_iam",
        "public_exposure",
        "missing_lifecycle",
        "encryption_disabled",
        "force_new_change",
    }
)

#: Base packs this scanner embeds and the Go oracle never had, by provider.
ADDED_BASE_PACKS = {
    "archive": "archive-base",
    "azuread": "azuread-base",
    "cloudflare": "cloudflare-base",
    "cloudinit": "cloudinit-base",
    "google": "google-base",
    "helm": "helm-base",
    "kubernetes": "kubernetes-base",
    "local": "local-base",
    "null": "null-base",
    "random": "random-base",
    "terraform": "terraform-base",
    "time": "time-base",
    "tls": "tls-base",
}

#: Resource types added to the AWS and Azure base packs after the port, 14 and 2.
ADDED_BASE_TYPES = 16

_PACK_BANNER = re.compile(r"rule packs \[(.*?)\] \((.*?); (\d+) resource types\)")


def _shipped_types(provider: str) -> int:
    shipped = resources.files("tfpdf.schema") / "data" / f"pack_{provider}_base.json.gz"
    return len(json.loads(gzip.decompress(shipped.read_bytes()))["resources"])


def _without_added_packs(err: str) -> str:
    """The stderr banner as the Go oracle writes it: without the added packs, their provider
    and their resource types, wherever they sort in the list. A banner that does not have the
    expected shape is left as it is, so the comparison fails."""

    def strip(found: re.Match[str]) -> str:
        pack_ids = found.group(1).split()
        added = [p for p, pack_id in ADDED_BASE_PACKS.items() if pack_id in pack_ids]
        kept_ids = [pack_id for pack_id in pack_ids if pack_id not in ADDED_BASE_PACKS.values()]
        kept_versions = [
            entry for entry in found.group(2).split(", ") if entry.split(" ")[0] not in added
        ]
        types = int(found.group(3)) - sum(_shipped_types(provider) for provider in added)
        types -= ADDED_BASE_TYPES
        return (
            f"rule packs [{' '.join(kept_ids)}] "
            f"({', '.join(kept_versions)}; {types} resource types)"
        )

    return _PACK_BANNER.sub(strip, err)


def _without_rules(sarif: str, rule_ids: frozenset[str]) -> dict[str, object]:
    """A SARIF document without the named rules in its driver, and without the help text of
    the rules rewritten after the port."""
    document = json.loads(sarif)
    for run in document["runs"]:
        driver = run["tool"]["driver"]
        driver["rules"] = [
            {key: value for key, value in rule.items() if key != "help"}
            if rule["id"] in REWRITTEN_HELP
            else rule
            for rule in driver["rules"]
            if rule["id"] not in rule_ids
        ]
    return document


@pytest.mark.parametrize("artefact", ["sarif.json", "cq.json", "err"])
def test_machine_readable_output_is_byte_identical(both: Path, artefact: str) -> None:
    """Compare SARIF, Code Quality, and coverage output against the Go oracle byte for byte,
    except for SARIF rules this scanner retired on purpose and the provider version each pack
    stamps into documentation links, and SARIF rules and base packs added after the port. Match the oracle's
    stamped version to the installed Python package.
    """
    go = _mask_pack_versions((both / f"go.{artefact}").read_text(encoding="utf-8"))
    py = _mask_pack_versions(
        _without_added_findings(
            artefact,
            _without_added_packs((both / f"py.{artefact}").read_text(encoding="utf-8")),
        )
    )
    if artefact == "sarif.json":
        # Retired and added rules are the deliberate differences from the Go oracle. Every other
        # rule, every result and every ruleIndex must still match.
        listed = {
            rule["id"] for run in json.loads(py)["runs"] for rule in run["tool"]["driver"]["rules"]
        }
        assert not listed & RETIRED_SARIF_RULES, "a retired rule is listed again"
        assert _without_rules(go, RETIRED_SARIF_RULES) == _without_rules(py, ADDED_SARIF_RULES)
        return
    assert go == py


def _rows(path: Path) -> list[tuple[str, ...]]:
    out: list[tuple[str, ...]] = []
    for line in _mask_pack_versions(path.read_text(encoding="utf-8")).splitlines():
        if not line.startswith("| ") or "|---" in line:
            continue
        cells = tuple(c.strip() for c in line.strip().strip("|").split("|"))
        if len(cells) >= 6 and cells[0].split()[-1] in (
            "low",
            "medium",
            "high",
            "critical",
        ):
            out.append(cells)
    return out


def test_the_pr_comment_reports_exactly_the_same_findings(both: Path) -> None:
    """Compare report lines whatever their order: a report with more than ten problems starts
    with the ten to fix first, which the Go scanner did not do. tests/test_fix_first.py checks
    that order.
    """
    go = _rows(both / "go.md")
    # The report shows category titles, not ids, so an added finding is recognised by its
    # place and its message.
    py = [
        row
        for row in _rows(both / "py.md")
        if not any(
            (row[1].strip("`"), int(row[2])) == (path, line) and phrase in row[5]
            for _, path, line, phrase in ADDED_FIXTURE_FINDINGS
        )
    ]

    assert len(go) == len(py)
    assert Counter(go) == Counter(py), "the same findings, exactly"


def test_the_python_report_is_stable_across_runs(repo: Path, tmp_path: Path) -> None:
    """Pin deterministic report ordering across repeated scans."""
    digests = set()
    for i in range(3):
        _run(_PY_ENTRY, repo, tmp_path, f"run{i}", "--base-ref", "HEAD~1", "--head-ref", "HEAD")
        digests.add((tmp_path / f"run{i}.md").read_text())
    assert len(digests) == 1


#: Credential findings the Go oracle reports on its fixture corpus and this scanner no longer
#: does, on purpose, keyed by file and line. Four are values written to be replaced (the AWS
#: documentation keys, "changeme"); one is a random value under `value`, an attribute name the
#: entropy fallback no longer measures. Any other difference still fails the comparison.
RETIRED_CORPUS_FINDINGS = frozenset(
    {
        ("testdata/fixtures/credential_values.tf", 5),
        ("testdata/fixtures/tutorial_golden.tf", 23),
        ("testdata/fixtures/tutorial_golden.tf", 144),
        ("testdata/fixtures/tutorial_golden.tf", 150),
        ("testdata/fixtures/tutorial_golden.tf", 184),
        ("testdata/fixtures/tutorial_pattern.tf", 4),
    }
)


def _retired(category: str, path: str, line: int) -> bool:
    return category == "tutorial_pattern" and (path, line) in RETIRED_CORPUS_FINDINGS


def _sarif_without_retired_findings(document: dict[str, Any]) -> dict[str, Any]:
    for run in document["runs"]:
        run["results"] = [
            result
            for result in run["results"]
            if not _retired(
                result["ruleId"],
                result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                result["locations"][0]["physicalLocation"]["region"]["startLine"],
            )
        ]
    return document


#: The informational entry naming resources no schema pack could check, added after the port:
#: a SARIF run invocation and one Code Quality issue. Removed before comparing with the oracle.
UNCHECKED_RESOURCES_ID = "unchecked_resources"


def _sarif_without_unchecked_resources(document: dict[str, Any]) -> dict[str, Any]:
    for run in document["runs"]:
        run.pop("invocations", None)
    return document


def test_full_repo_scan_agrees_over_the_go_fixture_corpus(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """Compare the larger historical Go fixture corpus when its checkout is available, except for
    the credential findings retired on purpose."""
    core = Path(__file__).resolve().parents[2] / "core"
    if not (core / ".git").exists() or shutil.which("git") is None:
        pytest.skip("the sibling core/ git tree is not available")

    out = tmp_path_factory.mktemp("fullrepo")
    go_code = _run([GO_BINARY], core, out, "go", "--full-repo-scan")
    py_code = _run(_PY_ENTRY, core, out, "py", "--full-repo-scan")
    assert go_code == py_code

    go_sarif = _mask_pack_versions((out / "go.sarif.json").read_text(encoding="utf-8"))
    py_sarif = _mask_pack_versions((out / "py.sarif.json").read_text(encoding="utf-8"))
    assert _sarif_without_retired_findings(
        _without_rules(go_sarif, RETIRED_SARIF_RULES)
    ) == _sarif_without_unchecked_resources(_without_rules(py_sarif, ADDED_SARIF_RULES))

    # Compared as data rather than bytes once findings are removed: the byte-level encoding is
    # pinned by test_machine_readable_output_is_byte_identical.
    go_quality = json.loads(_mask_pack_versions((out / "go.cq.json").read_text(encoding="utf-8")))
    py_quality = [
        issue
        for issue in json.loads(
            _mask_pack_versions((out / "py.cq.json").read_text(encoding="utf-8"))
        )
        if issue["check_name"] != UNCHECKED_RESOURCES_ID
    ]
    go_quality = [
        issue
        for issue in go_quality
        if not _retired(
            issue["check_name"], issue["location"]["path"], issue["location"]["lines"]["begin"]
        )
    ]
    assert go_quality == py_quality

    go = [
        row
        for row in _rows(out / "go.md")
        if not (
            row[3] == "Tutorial-copy pattern"
            and (row[1].strip("`"), int(row[2])) in RETIRED_CORPUS_FINDINGS
        )
    ]
    py = _rows(out / "py.md")
    assert len(go) > 50, "expected the fixture corpus to produce a substantial report"
    assert Counter(go) == Counter(py)
    assert [(r[1], int(r[2])) for r in go] == [(r[1], int(r[2])) for r in py]
