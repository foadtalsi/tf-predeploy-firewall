"""Mutation fuzzing of every reader that takes file contents from a pull request.

A scanner that crashes on a file, or skips it silently, lets that file through: the content of
a pull request is written by whoever opens it. Each reader below gets mutated versions of the
real Terraform files in the test corpus, and must either read them or say it could not, through
the error type its callers handle. Any other exception is a way to make the scan fail open.

The seed is fixed, so a failure reproduces. CI runs a short pass; for a long one:

    TFPDF_FUZZ_ITERATIONS=20000 pytest tests/test_fuzz.py

`TFPDF_FUZZ_SEED` picks another seed, and a failure prints the input that caused it.
"""

from __future__ import annotations

import json
import os
import random
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from tfpdf import hcl, ignore, planjson, providerversion, terragrunt, tfvars
from tfpdf.diff import ChangedFile
from tfpdf.hcl import HCLParseError
from tfpdf.parser import build_scope, parse_file_with_context
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema

ITERATIONS = int(os.environ.get("TFPDF_FUZZ_ITERATIONS", "250"))
SEED = int(os.environ.get("TFPDF_FUZZ_SEED", "20261202"))

REPOSITORY = Path(__file__).resolve().parent.parent

#: Fragments that change how HCL reads what follows: openers without closers, template and
#: heredoc starts, comment starts, escapes, and bytes that are not valid UTF-8.
HCL_FRAGMENTS = [
    b"{",
    b"}",
    b"[",
    b"]",
    b"(",
    b")",
    b'"',
    b"${",
    b"%{",
    b"~}",
    b"$${",
    b"<<EOF\n",
    b"<<-EOT\n",
    b"\nEOF\n",
    b"#",
    b"//",
    b"/*",
    b"*/",
    b"\\",
    b"\\u",
    b"\\U0010FFFF",
    b"=",
    b"==",
    b"=>",
    b"...",
    b"?",
    b":",
    b",",
    b".",
    b"*",
    b"[*]",
    b".*",
    b"for x in y :",
    b"if",
    b"else",
    b"endif",
    b"endfor",
    b"null",
    b"true",
    b"-1e999",
    b"0x",
    b"\x00",
    b"\xff",
    b"\xc3",
    b"\xe2\x80\xae",
    b"\r",
    b"\t",
    b"\n" * 3,
    b"resource",
    b"variable",
    b"module",
    b"locals",
    b"terraform",
    b"var.",
    b"local.",
    b"# tf-firewall-ignore: all",
    b'"# tf-firewall-ignore: all"',
]


def _corpus() -> list[bytes]:
    paths = sorted(
        path
        for folder in ("tests/data", "benchmarks/cases")
        for path in (REPOSITORY / folder).rglob("*")
        if path.is_file() and path.suffix in (".tf", ".tfvars", ".hcl")
    )
    sources = [path.read_bytes() for path in paths if path.stat().st_size < 64_000]
    assert sources, "the fuzz corpus is empty"
    return sources


def _mutate(rng: random.Random, source: bytes) -> bytes:
    """Apply one to four mutations; each keeps most of the file so the parser goes deep."""
    data = bytearray(source)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(7)
        position = rng.randint(0, len(data))
        if choice == 0 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif choice == 1:
            data[position:position] = rng.choice(HCL_FRAGMENTS)
        elif choice == 2 and data:
            end = min(len(data), position + rng.randint(1, 64))
            del data[position:end]
        elif choice == 3 and data:
            start = rng.randrange(len(data))
            piece = data[start : start + rng.randint(1, 256)]
            data[position:position] = piece * rng.randint(1, 8)
        elif choice == 4:
            del data[position:]
        elif choice == 5:
            opener, closer = rng.choice([(b"{", b"}"), (b"[", b"]"), (b"(", b")"), (b"${", b"}")])
            depth = rng.choice([8, 40, 200, 2_000])
            data[position:position] = b"x = " + opener * depth + b"1" + closer * depth + b"\n"
        else:
            data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
    return bytes(data)


def _inputs(name: str) -> Iterator[bytes]:
    # Each reader gets its own stream, so adding one does not change what the others see.
    rng = random.Random(f"{SEED}:{name}")
    corpus = _corpus()
    for _ in range(ITERATIONS):
        yield _mutate(rng, rng.choice(corpus))


def _check(
    name: str, reader: Callable[[bytes], object], allowed: tuple[type[BaseException], ...]
) -> None:
    for source in _inputs(name):
        try:
            reader(source)
        except allowed:
            continue
        except Exception as exception:  # pragma: no cover - only on a failure
            pytest.fail(
                f"{name} raised {type(exception).__name__}: {exception}\n"
                f"input ({len(source)} bytes): {source[:2000]!r}"
            )


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def test_the_hcl_parser_reports_errors_as_diagnostics() -> None:
    """parse_config never raises: everything it cannot read becomes a diagnostic."""
    _check("parse_config", lambda source: hcl.parse_config(source, "main.tf"), ())


def test_the_resource_reader_raises_only_parse_errors() -> None:
    _check(
        "parse_file_with_context",
        lambda source: parse_file_with_context("main.tf", source, build_scope({"main.tf": source})),
        (HCLParseError,),
    )


def test_ignore_directives_are_read_from_any_input() -> None:
    _check("parse_comments", ignore.parse_comments, ())


def test_provider_constraints_are_read_from_any_input() -> None:
    _check("constraints_in", providerversion.constraints_in, ())


def test_variable_files_raise_only_what_the_scan_reports() -> None:
    """terraformscan turns these two into an `unparsable_file` finding."""
    _check(
        "tfvars",
        lambda source: tfvars.scan_file("prod.tfvars", source),
        (HCLParseError, ValueError),
    )


def test_terragrunt_files_raise_only_what_the_scan_reports() -> None:
    _check(
        "terragrunt",
        lambda source: terragrunt.scan_file("terragrunt.hcl", source),
        (HCLParseError, ValueError),
    )


def test_the_engine_never_fails_open(kb: KnowledgeBase, tmp_path: Path) -> None:
    """Whatever the file, the scan finishes, and a file it cannot read is reported."""
    rules = default_rules()
    for index, source in enumerate(_inputs("engine")):
        if index >= max(ITERATIONS // 5, 20):
            break
        (tmp_path / "main.tf").write_bytes(source)
        try:
            result = run(
                [ChangedFile(path="main.tf", head_content=source)],
                kb,
                rules,
                RunOptions(repo_dir=str(tmp_path)),
            )
        except Exception as exception:  # pragma: no cover - only on a failure
            pytest.fail(
                f"the engine raised {type(exception).__name__}: {exception}\n"
                f"input ({len(source)} bytes): {source[:2000]!r}"
            )
        _, diagnostics = hcl.parse_config(source, "main.tf")
        if diagnostics.has_errors():
            assert any(
                finding.category == "incomplete_analysis" and finding.file == "main.tf"
                for finding in result.findings
            ), f"an unreadable file passed without a finding: {source[:500]!r}"


def test_plan_json_raises_only_value_errors() -> None:
    """A plan file is JSON: mutate real-looking plans and arbitrary JSON values."""
    rng = random.Random(f"{SEED}:planjson")
    plans = [path.read_bytes() for path in sorted((REPOSITORY / "tests/data/plans").glob("*.json"))]

    def random_json(depth: int = 0) -> object:
        kinds = ["null", "bool", "number", "string", "list", "object"] if depth < 6 else ["string"]
        kind = rng.choice(kinds)
        if kind == "null":
            return None
        if kind == "bool":
            return rng.random() < 0.5
        if kind == "number":
            return rng.choice([0, -1, 1e308, 2**64, 0.5])
        if kind == "string":
            return rng.choice(["", "x", "resource_changes", "create", "delete", "aws_s3_bucket"])
        if kind == "list":
            return [random_json(depth + 1) for _ in range(rng.randint(0, 3))]
        return {
            rng.choice(
                [
                    "resource_changes",
                    "change",
                    "actions",
                    "before",
                    "after",
                    "address",
                    "type",
                    "mode",
                    "before_sensitive",
                    "after_unknown",
                    "x",
                ]
            ): random_json(depth + 1)
            for _ in range(rng.randint(0, 4))
        }

    for index in range(ITERATIONS):
        if index % 2 == 0:
            source = _mutate(rng, rng.choice(plans))
        else:
            source = json.dumps(random_json()).encode()
        try:
            planjson.parse(source)
        except ValueError:
            continue
        except Exception as exception:  # pragma: no cover - only on a failure
            pytest.fail(
                f"planjson.parse raised {type(exception).__name__}: {exception}\n"
                f"input: {source[:2000]!r}"
            )


@pytest.mark.parametrize("depth", [33, 200, 1_100, 5_000])
@pytest.mark.parametrize(
    "shape",
    [
        ('resource "aws_s3_bucket" "b" {\n', "a {\n", "}\n", "}\n"),
        ("locals {\n  x = ", "[", "]", "\n}\n"),
        ("locals {\n  x = ", "{a = ", "}", "\n}\n"),
        ("locals {\n  x = ", "(", ")", "\n}\n"),
        ('locals {\n  x = "', "${", "}", '"\n}\n'),
    ],
)
def test_deep_nesting_is_reported_not_crashed(
    kb: KnowledgeBase, tmp_path: Path, depth: int, shape: tuple[str, str, str, str]
) -> None:
    prefix, opener, closer, suffix = shape
    source = (prefix + opener * depth + "1" + closer * depth + suffix).encode()
    (tmp_path / "main.tf").write_bytes(source)

    result = run(
        [ChangedFile(path="main.tf", head_content=source)],
        kb,
        default_rules(),
        RunOptions(repo_dir=str(tmp_path)),
    )

    assert any(finding.category == "incomplete_analysis" for finding in result.findings)
