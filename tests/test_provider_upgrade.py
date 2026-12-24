"""What moving a provider to another version breaks: the comparison, then the command against a
stub service."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from httpstub import Request, Response, StubServer
from tfpdf.cli.main import main
from tfpdf.diff import ChangedFile
from tfpdf.licensing import signedpack
from tfpdf.providerversion import ProviderPin
from tfpdf.schema.loader import parse_pack
from tfpdf.upgrade import ProviderSchema, UpgradeReport, check_upgrade, version_in_use

ed25519_keys = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")

META = ["count", "for_each", "depends_on", "provider", "lifecycle", "id"]

OLD: dict[str, Any] = {
    "aws_gone": {"top_level": [*META, "name"], "required": ["name"]},
    "aws_thing": {
        "top_level": [*META, "name", "size", "legacy", "rule", "old_output", "tier"],
        "nested_blocks": {"rule": ["port", "old_port"], "rule.inner": ["depth"]},
        "required": ["name"],
        "force_new_top_level": ["name"],
        "read_only": ["id", "old_output"],
    },
}
NEW: dict[str, Any] = {
    "aws_thing": {
        "top_level": [*META, "name", "size", "rule", "zone", "settings", "tier"],
        "nested_blocks": {"rule": ["port"], "settings": ["mode"]},
        "required": ["name", "zone"],
        "force_new_top_level": ["name", "size"],
        "force_new_nested": {"rule": ["port"]},
        "read_only": ["id", "tier"],
        "object_arguments": ["settings"],
    },
}


#: What the generator could not read in OLD: tier may already recreate the resource.
UNREAD = {"aws_thing": {"": ["tier"]}}


def _pack(version: str, resources: dict[str, Any], records_unread: bool = True) -> bytes:
    document: dict[str, Any] = {
        "format_version": 1,
        "id": "aws-full",
        "provider": "aws",
        "provider_version": version,
        "resources": resources,
    }
    if records_unread:
        document["force_new_unread"] = UNREAD
    return gzip.compress(json.dumps(document).encode(), mtime=0)


def _schema(version: str, resources: dict[str, Any]) -> ProviderSchema:
    return ProviderSchema(parse_pack(_pack(version, resources)))


PINNED = 'terraform {\n  required_providers {\n    aws = "~> 5.0"\n  }\n}\n'


def _check(
    files: dict[str, str], tmp_path: Path, old: dict[str, Any] | None = OLD
) -> UpgradeReport:
    changed = []
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
        changed.append(ChangedFile(path=path, head_content=text.encode()))
    older = {"5.9.0": _schema("5.9.0", old)} if old is not None else {}
    return check_upgrade(changed, str(tmp_path), _schema("6.1.0", NEW), older)


def _found(report: UpgradeReport) -> list[tuple[str, int, str]]:
    return [(impact.kind, impact.line, impact.message) for impact in report.impacts]


VALID = 'resource "aws_thing" "a" {\n  name = "x"\n  zone = "z"\n%s}\n'


def test_a_resource_valid_in_both_versions_is_not_reported(tmp_path: Path) -> None:
    report = _check({"main.tf": VALID % "  rule {\n  }\n"}, tmp_path)

    assert report.impacts == []
    assert report.resources_checked == 1
    assert report.current_versions == ["5.9.0"]


def test_a_removed_resource_type(tmp_path: Path) -> None:
    report = _check({"main.tf": 'resource "aws_gone" "a" {\n  name = "x"\n}\n'}, tmp_path)
    assert _found(report) == [("removed_type", 1, "aws_gone no longer exists in 6.1.0")]


@pytest.mark.parametrize(
    ("written", "line", "message"),
    [
        ("  legacy = 1\n", 4, '"legacy" no longer exists in 6.1.0'),
        ("  rule {\n    old_port = 1\n  }\n", 5, '"rule.old_port" no longer exists in 6.1.0'),
        (
            '  dynamic "rule" {\n    for_each = [1]\n    content {\n      old_port = 1\n    }\n  }\n',
            7,
            '"rule.old_port" no longer exists in 6.1.0',
        ),
        ("  never = 1\n", 4, '"never" does not exist in 6.1.0'),
        ("  tier = 1\n", 4, '"tier" cannot be set in 6.1.0: the provider computes it'),
    ],
)
def test_a_removed_argument(tmp_path: Path, written: str, line: int, message: str) -> None:
    report = _check({"main.tf": VALID % written}, tmp_path)
    assert _found(report) == [("removed_argument", line, message)]


def test_a_removed_block_is_reported_once_whatever_it_holds(tmp_path: Path) -> None:
    old = {"aws_thing": {**OLD["aws_thing"]}}
    old["aws_thing"]["top_level"] = [*OLD["aws_thing"]["top_level"], "logging"]
    old["aws_thing"]["nested_blocks"] = {"logging": ["enable", "target"], "logging.target": ["x"]}

    written = "  logging {\n    enable = true\n    target {\n      x = 1\n    }\n  }\n"
    report = _check({"main.tf": VALID % written}, tmp_path, old)

    assert _found(report) == [("removed_argument", 4, '"logging" no longer exists in 6.1.0')]


def test_a_new_required_argument(tmp_path: Path) -> None:
    report = _check({"main.tf": 'resource "aws_thing" "a" {\n  name = "x"\n}\n'}, tmp_path)
    assert _found(report) == [("new_required_argument", 1, '"zone" is required in 6.1.0')]


def test_a_block_that_must_be_written_as_an_argument(tmp_path: Path) -> None:
    block = _check({"main.tf": VALID % '  settings {\n    mode = "a"\n  }\n'}, tmp_path)
    assert [impact.kind for impact in block.impacts] == ["block_to_argument"]

    argument = _check({"main.tf": VALID % '  settings = {\n    mode = "a"\n  }\n'}, tmp_path)
    assert argument.impacts == []


def test_an_argument_that_newly_recreates_breaks_nothing(tmp_path: Path) -> None:
    written = "  size = 2\n  rule {\n    port = 1\n  }\n"
    report = _check({"main.tf": VALID % written}, tmp_path)

    assert [(impact.kind, impact.line) for impact in report.impacts] == [
        ("recreates", 4),
        ("recreates", 6),
    ]
    assert report.breaking == []


def test_replacement_data_missing_from_the_old_version_is_said_not_guessed(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.tf").write_text(VALID % "  size = 2\n")
    changed = [ChangedFile(path="main.tf", head_content=(VALID % "  size = 2\n").encode())]
    old = ProviderSchema(parse_pack(_pack("5.9.0", OLD, records_unread=False)))

    report = check_upgrade(changed, str(tmp_path), _schema("6.1.0", NEW), {"5.9.0": old})

    assert report.impacts == []
    assert any("newly recreate" in limit for limit in report.limits)


def test_an_argument_the_old_version_leaves_in_doubt_is_not_announced(tmp_path: Path) -> None:
    new = {name: dict(entry) for name, entry in NEW.items()}
    new["aws_thing"] |= {"force_new_top_level": ["name", "size", "tier"], "read_only": ["id"]}
    source = VALID % "  size = 2\n  tier = 1\n"
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]

    report = check_upgrade(
        changed, str(tmp_path), _schema("6.1.0", new), {"5.9.0": _schema("5.9.0", OLD)}
    )

    assert [(impact.kind, impact.line) for impact in report.impacts] == [("recreates", 4)]


def test_a_reference_to_an_attribute_that_is_gone(tmp_path: Path) -> None:
    files = {
        "main.tf": VALID % "",
        "outputs.tf": (
            'output "x" {\n  value = aws_thing.a.old_output\n}\n'
            'output "y" {\n  value = aws_thing.a.name\n}\n'
            'output "z" {\n  value = aws_thing.a.typo\n}\n'
        ),
    }
    report = _check(files, tmp_path)

    (impact,) = report.impacts
    assert (impact.kind, impact.file, impact.line) == ("removed_attribute", "outputs.tf", 2)
    assert impact.breaks


def test_a_reference_through_an_index_is_followed(tmp_path: Path) -> None:
    files = {
        "main.tf": VALID % "  count = 1\n",
        "outputs.tf": 'output "x" {\n  value = aws_thing.a[0].old_output\n}\n',
    }
    assert [i.kind for i in _check(files, tmp_path).impacts] == ["removed_attribute"]


def test_without_the_old_schema_only_what_the_new_one_refuses_is_reported(tmp_path: Path) -> None:
    files = {
        "main.tf": VALID % "  legacy = 1\n  size = 2\n",
        "outputs.tf": 'output "x" {\n  value = aws_thing.a.old_output\n}\n',
    }
    report = _check(files, tmp_path, None)

    assert _found(report) == [("removed_argument", 4, '"legacy" does not exist in 6.1.0')]
    assert report.current_versions == []
    assert any("not available" in limit for limit in report.limits)


def test_other_providers_and_data_sources_are_left_out(tmp_path: Path) -> None:
    text = 'resource "random_id" "r" {\n  nope = 1\n}\ndata "aws_gone" "d" {\n}\n'
    report = _check({"main.tf": text}, tmp_path)
    assert report.impacts == []
    assert report.resources_checked == 0


def test_constraints_that_refuse_the_target_are_listed_where_they_are_written(
    tmp_path: Path,
) -> None:
    files = {
        "versions.tf": PINNED,
        "main.tf": VALID % "",
        "ready/versions.tf": PINNED.replace("~> 5.0", ">= 5.0"),
        "ready/main.tf": VALID % "",
    }
    assert _check(files, tmp_path).pins_to_change == [("versions.tf", "~> 5.0")]


def test_what_could_not_be_checked_is_listed(tmp_path: Path) -> None:
    files = {
        "broken.tf": 'resource "aws_thing" {\n',
        "main.tf": (
            'module "far" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
            'module "near" {\n  source = "./near"\n}\n'
        ),
        "empty.tf": "",
    }
    report = _check(files, tmp_path)
    assert report.unread_files == ["broken.tf"]
    assert report.external_modules == [("module.far", "terraform-aws-modules/vpc/aws")]


def test_a_json_configuration_is_checked_with_its_own_lines(tmp_path: Path) -> None:
    text = json.dumps(
        {
            "resource": {
                "aws_thing": {"a": {"name": "x", "zone": "z", "legacy": 1, "settings": {"mode": 1}}}
            }
        },
        indent=1,
    )
    (impact,) = _check({"main.tf.json": text}, tmp_path).impacts
    assert impact.kind == "removed_argument"
    assert '"legacy"' in text.splitlines()[impact.line - 1]


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        (None, "5.9.0"),
        ("~> 5.0", "5.9.0"),
        ("~> 4.0", "4.8.0"),
        ("5.2.0", "5.9.0"),  # The nearest known schema of the same major version.
        ("4.1.0", "4.8.0"),
        (">= 4.0", "5.9.0"),
        ("3.1.0", None),
        ("6.0.0", None),
        ("~> 6.0", None),
    ],
)
def test_the_version_compared_with(constraint: str | None, expected: str | None) -> None:
    pin = ProviderPin(constraint, ()) if constraint is not None else None
    assert version_in_use(pin, ["4.8.0", "5.9.0", "6.1.0"], "6.1.0") == expected


def test_a_module_that_nothing_calls_has_the_version_of_the_directory_above(tmp_path: Path) -> None:
    already_upgraded = PINNED.replace("~> 5.0", "~> 6.0")
    module = VALID % ""
    report = _check(
        {"infra/main.tf": already_upgraded, "infra/modules/a/main.tf": module}, tmp_path
    )
    assert report.resources_checked == 1
    assert report.current_versions == []

    report = _check({"infra/main.tf": PINNED, "infra/modules/a/main.tf": module}, tmp_path)
    assert report.current_versions == ["5.9.0"]


# --- data sources and provider blocks ---------------------------------------


def _schema_with_data(
    version: str, data_sources: dict[str, Any], configuration: dict[str, Any], provider: str = "aws"
) -> ProviderSchema:
    document = {
        "format_version": 1,
        "provider": provider,
        "provider_version": version,
        "resources": {"aws_thing": {"top_level": ["name", "id"]}},
        "data_sources": data_sources,
        "provider_configuration": configuration,
    }
    return ProviderSchema(parse_pack(gzip.compress(json.dumps(document).encode())))


def _check_beside_resources(text: str, tmp_path: Path, name: str = "main.tf") -> UpgradeReport:
    old = _schema_with_data(
        "5.9.0",
        {
            "aws_zone": {"top_level": ["name", "id", "zones"], "read_only": ["id", "zones"]},
            "aws_gone": {"top_level": ["name", "id"]},
        },
        {"top_level": ["alias", "region", "cluster"], "nested_blocks": {"cluster": ["host"]}},
    )
    new = _schema_with_data(
        "6.1.0",
        {"aws_zone": {"top_level": ["name", "id", "filter", "count"], "read_only": ["id", "name"]}},
        {
            "top_level": ["alias", "region", "cluster"],
            "nested_blocks": {"cluster": ["host"]},
            "object_arguments": ["cluster"],
        },
    )
    content = (text if name.endswith(".json") else PINNED + text).encode()
    (tmp_path / name).write_bytes(content)
    files = [ChangedFile(path=name, head_content=content)]
    return check_upgrade(files, str(tmp_path), new, {"5.9.0": old})


@pytest.mark.parametrize(
    ("text", "kind", "message"),
    [
        (
            'provider "aws" {\n  cluster {\n    host = "h"\n  }\n}\n',
            "block_to_argument",
            '"cluster" is not a block in 6.1.0: write it as an argument, cluster = ...',
        ),
        (
            'data "aws_zone" "z" {\n  name = "x"\n}\n',
            "removed_argument",
            '"name" cannot be set in 6.1.0: the provider computes it',
        ),
        (
            'data "aws_gone" "z" {\n  name = "x"\n}\n',
            "removed_type",
            "the data source aws_gone no longer exists in 6.1.0",
        ),
        (
            'data "aws_zone" "z" {}\noutput "o" {\n  value = data.aws_zone.z.zones[0]\n}\n',
            "removed_attribute",
            "data.aws_zone.z.zones is read here and no longer exists in 6.1.0",
        ),
        (
            'data "aws_zone" "z" {\n  count = 1\n}\n'
            'output "o" {\n  value = data.aws_zone.z[0].zones\n}\n',
            "removed_attribute",
            "data.aws_zone.z.zones is read here and no longer exists in 6.1.0",
        ),
    ],
)
def test_data_sources_and_provider_blocks_are_compared(
    text: str, kind: str, message: str, tmp_path: Path
) -> None:
    report = _check_beside_resources(text, tmp_path)
    assert [(impact.kind, impact.message) for impact in report.impacts] == [(kind, message)]
    assert report.resources_checked == 1
    assert not any("Data sources" in limit for limit in report.limits)


@pytest.mark.parametrize(
    "text",
    [
        'provider "aws" {\n  alias   = "west"\n  region  = "x"\n  cluster = { host = "h" }\n}\n',
        'data "aws_zone" "z" {}\noutput "o" {\n  value = data.aws_zone.z.id\n}\n',
        # Another provider's blocks.
        'provider "google" {\n  cluster {}\n}\ndata "google_zone" "z" {\n  zones = 1\n}\n',
    ],
)
def test_valid_data_sources_and_provider_blocks_are_not_reported(text: str, tmp_path: Path) -> None:
    assert _check_beside_resources(text, tmp_path).impacts == []


def test_a_block_that_became_a_map_is_reported(tmp_path: Path) -> None:
    old = _schema("5.9.0", {"aws_a": {"top_level": ["header"], "nested_blocks": {"header": ["n"]}}})
    new = _schema(
        "6.1.0",
        {
            "aws_a": {
                "top_level": ["header", "timeouts", "lifecycle", "provisioner"],
                "nested_blocks": {"timeouts": []},
            }
        },
    )
    valid = '  lifecycle {}\n  timeouts {}\n  provisioner "local-exec" {}\n'
    text = f'resource "aws_a" "a" {{\n  header {{\n    n = 1\n  }}\n{valid}}}\n'.encode()
    (tmp_path / "main.tf").write_bytes(text)
    files = [ChangedFile(path="main.tf", head_content=text)]
    report = check_upgrade(files, str(tmp_path), new, {"5.9.0": old})
    assert _found(report) == [
        (
            "block_to_argument",
            2,
            '"header" is not a block in 6.1.0: write it as an argument, header = ...',
        )
    ]


def test_the_blocks_inside_a_block_to_rewrite_are_not_listed_again(tmp_path: Path) -> None:
    names = {"top_level": ["rule"], "nested_blocks": {"rule": ["match"]}}
    old = _schema("5.9.0", {"aws_a": names})
    new = _schema("6.1.0", {"aws_a": {**names, "object_arguments": ["rule"]}})
    text = b'resource "aws_a" "a" {\n  rule {\n    match {}\n  }\n}\n'
    (tmp_path / "main.tf").write_bytes(text)
    files = [ChangedFile(path="main.tf", head_content=text)]
    report = check_upgrade(files, str(tmp_path), new, {"5.9.0": old})
    assert [impact.line for impact in report.impacts] == [2]


def test_a_provider_block_written_in_json_may_hold_an_object(tmp_path: Path) -> None:
    text = json.dumps({"provider": {"aws": {"cluster": {"host": "h"}}}})
    assert _check_beside_resources(text, tmp_path, "main.tf.json").impacts == []


def test_a_schema_without_data_sources_says_they_are_not_compared(tmp_path: Path) -> None:
    report = _check({"main.tf": VALID % "" + 'data "aws_gone" "z" {}\n'}, tmp_path)
    assert report.impacts == []
    assert report.resources_checked == 1
    assert "Data sources and provider configuration blocks are not compared." in report.limits


# --- the command -----------------------------------------------------------


class Service:
    """The hosted service with two versions of one provider."""

    def __init__(self) -> None:
        private_key = ed25519_keys.Ed25519PrivateKey.generate()
        self.public_key_hex = private_key.public_key().public_bytes_raw().hex()
        self.private_key = private_key
        self.packs = {"5.9.0": _pack("5.9.0", OLD), "6.1.0": _pack("6.1.0", NEW)}
        self.signed_as: dict[str, str] = {}
        self.refusal: Response | None = None
        self.record_status = 200
        self.recorded: list[Any] = []
        self.downloads: list[str] = []

    def __call__(self, request: Request) -> Response:
        if self.refusal is not None:
            return self.refusal
        if request.path == "/v1/provider-upgrades":
            self.recorded.append(request.body)
            return Response(status=self.record_status, body={"error": "no"})
        if request.path == "/v1/provider-versions/aws":
            return Response(
                body={
                    "versions": [
                        {"version": version, "sha256": hashlib.sha256(pack).hexdigest()}
                        for version, pack in self.packs.items()
                    ]
                }
            )
        version = request.path.rpartition("/")[2]
        self.downloads.append(version)
        body = self.packs[version]
        return Response(raw=body, headers={"X-Pack-Signature": self.signature(version, body)})

    def signature(self, version: str, body: bytes) -> str:

        name = f"aws@{self.signed_as.get(version, version)}"
        message = signedpack.online_signed_bytes(name, body)
        return "test:" + base64.b64encode(self.private_key.sign(message)).decode()


Run = Callable[..., tuple[int, str, str]]


@pytest.fixture
def service() -> Service:
    return Service()


@pytest.fixture
def run(
    service: Service,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> Iterator[Run]:
    monkeypatch.setitem(signedpack.TRUSTED_PACK_KEYS, "test", service.public_key_hex)
    monkeypatch.setenv("TFPDF_CACHE_DIR", str(tmp_path / "cache"))
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "main.tf").write_text(VALID % "  legacy = 1\n")
    with StubServer(service) as server:

        def run_command(*arguments: str, key: str = "k") -> tuple[int, str, str]:
            command = [
                "--provider-upgrade=aws",
                f"--repo-dir={repository}",
                "--repo-name=acme/infra",
                f"--license-key={key}",
                f"--license-api-base={server.url}",
                *arguments,
            ]
            code = main(command)
            captured = capsys.readouterr()
            return code, captured.out, captured.err

        yield run_command


def test_the_command_reports_fails_and_sends_the_result(run: Run, service: Service) -> None:
    code, output, _ = run("--format=json")

    assert code == 1
    printed = json.loads(output)
    assert printed["breaking_count"] == 1
    assert printed["impacts"][0]["file"] == "main.tf"
    (sent,) = service.recorded
    assert sent == {**printed, "repo_full_name": "acme/infra"}


@pytest.mark.parametrize("output_format", ["text", "markdown"])
def test_the_report_in_words(run: Run, output_format: str) -> None:
    _, output, _ = run(f"--format={output_format}")
    assert "1 place(s) to change before moving to 6.1.0" in output
    assert "main.tf:4" in output
    assert "upgrade guide" in output


def test_a_configuration_ready_for_the_new_version_passes(run: Run, tmp_path: Path) -> None:
    (tmp_path / "repository" / "main.tf").write_text(VALID % "")
    code, output, _ = run("--format=text")
    assert code == 0
    assert "Nothing found that 6.1.0 refuses. 1 aws block(s) checked." in output


def test_each_version_is_downloaded_once(run: Run, service: Service) -> None:
    run()
    run()
    assert sorted(service.downloads) == ["5.9.0", "6.1.0"]


def test_a_version_published_again_is_downloaded_again(run: Run, service: Service) -> None:
    run()
    service.packs["6.1.0"] = _pack("6.1.0", {**NEW, "aws_added": {"top_level": META}})
    run()
    assert service.downloads.count("6.1.0") == 2


def test_a_version_signed_as_another_is_refused(run: Run, service: Service) -> None:
    service.signed_as["5.9.0"] = "6.1.0"
    code, output, error = run()
    assert (code, output) == (2, "")
    assert "was rejected" in error


def test_the_refusal_of_the_service_is_shown(run: Run, service: Service) -> None:
    service.refusal = Response(status=403, body={"error": "available on the Starter plan"})
    code, _, error = run()
    assert code == 2
    assert "available on the Starter plan" in error


def test_a_result_that_cannot_be_sent_does_not_hide_the_report(run: Run, service: Service) -> None:
    service.record_status = 500
    code, output, error = run("--format=text")
    assert code == 1
    assert "main.tf:4" in output
    assert "not sent to the dashboard" in error


@pytest.mark.parametrize("request_text", ["aws@", "aws@x", "nope", "aws@7", "aws@6.1.0.0", "@6"])
def test_a_request_that_cannot_be_answered(run: Run, request_text: str) -> None:
    code, output, _ = run(f"--provider-upgrade={request_text}")
    assert (code, output) == (2, "")


@pytest.mark.parametrize("request_text", ["aws@6", "aws@v6.1", "aws@6.1.0"])
def test_a_version_can_be_named_loosely(run: Run, request_text: str) -> None:
    code, output, _ = run(f"--provider-upgrade={request_text}", "--format=json")
    assert code == 1
    assert json.loads(output)["target_version"] == "6.1.0"


def test_the_command_needs_a_license_key(run: Run) -> None:
    code, _, error = run(key="")
    assert code == 2
    assert "needs a license key" in error


def test_names_from_the_repository_cannot_write_to_the_terminal(run: Run, tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    (repository / "x\x1b[2Jy.tf").write_text(VALID.replace('"a"', '"b"') % "  legacy = 1\n")
    _, output, _ = run("--format=text")
    assert "\x1b" not in output
