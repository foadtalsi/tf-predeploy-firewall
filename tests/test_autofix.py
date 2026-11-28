from unittest.mock import Mock

import pytest

from tfpdf.cli import autofix
from tfpdf.cli.arguments import build_parser
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding, Severity


@pytest.mark.parametrize(
    "before,after",
    [
        ("a\nb\n", "x\na\nb\n"),
        ("a\nb\n", "a\nx\nb\n"),
        ("a\nb\n", "a\nb\nx\n"),
        ("a\nb\n", "a\n"),
        ("a\nb\nc\n", "x\nb\ny\n"),
    ],
)
def test_github_replacement_reconstructs_corrected_file(before, after):
    fix = autofix.replacement(before, after)
    lines = before.splitlines()
    lines[fix.start_line - 1 : fix.end_line] = fix.lines
    assert lines == after.splitlines()


@pytest.mark.parametrize("answer,accepted", [("y", True), ("n", False), ("", False)])
def test_local_writes_only_after_acceptance(tmp_path, monkeypatch, answer, accepted):
    path = tmp_path / "main.tf"
    path.write_bytes(b"before\n")
    monkeypatch.setattr(autofix.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: answer)
    autofix.accept_local(path, b"before\n", "after\n")
    assert path.read_bytes() == (b"after\n" if accepted else b"before\n")


def test_stale_file_is_not_overwritten(tmp_path, monkeypatch):
    path = tmp_path / "main.tf"
    path.write_bytes(b"user edit")
    monkeypatch.setattr(autofix.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "y")
    with pytest.raises(ValueError, match="differs"):
        autofix.accept_local(path, b"scanned", "after")
    assert path.read_bytes() == b"user edit"


def test_noninteractive_never_prompts_or_writes(tmp_path, monkeypatch):
    path = tmp_path / "main.tf"
    path.write_bytes(b"before")
    monkeypatch.setattr(autofix.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr("builtins.input", Mock(side_effect=AssertionError("prompt")))
    autofix.accept_local(path, b"before", "after")
    assert path.read_bytes() == b"before"


@pytest.fixture
def proposal(tmp_path, monkeypatch):
    source = b'resource "aws_s3_bucket" "main" {\n  force_destroy = true\n}\n'
    corrected = source.decode().replace("true", "false")
    (tmp_path / "main.tf").write_bytes(source)
    args = build_parser().parse_args(
        ["--autofix", "--uncommitted", "--repo-dir", str(tmp_path), "--license-key", "test-key"]
    )
    finding = Finding(
        file="main.tf",
        line=2,
        category="test",
        severity=Severity.HIGH,
        resource="aws_s3_bucket.main",
        message="unsafe",
    )
    monkeypatch.setattr(
        autofix.terraformscan,
        "changed_terraform",
        lambda *_: [ChangedFile(path="main.tf", head_content=source)],
    )
    request = Mock(return_value={"fixed_code": corrected})
    monkeypatch.setattr(autofix, "send_json", request)
    return args, finding, request, source, corrected


def test_pr_proposes_without_writing_and_uses_authenticated_endpoint(proposal):
    args, finding, request, source, corrected = proposal
    autofix.propose(args, [finding], True)
    assert finding.fix.lines == ["  force_destroy = false"]
    assert finding.suggestion == corrected
    assert (autofix.Path(args.repo_dir) / "main.tf").read_bytes() == source
    assert request.call_args.args[1].endswith("/v1/autofix")
    assert request.call_args.args[2] == {"Authorization": "Bearer test-key"}
    assert request.call_args.args[3]["code_to_fix"] == source.decode()


@pytest.mark.parametrize("code", [None, "", "```hcl\nx\n```", 'resource "broken" {'])
def test_bad_model_output_leaves_findings_and_files_unchanged(proposal, code):
    args, finding, request, source, _ = proposal
    request.return_value = {"fixed_code": code}
    autofix.propose(args, [finding], True)
    assert finding.fix is None
    assert (autofix.Path(args.repo_dir) / "main.tf").read_bytes() == source


def test_waived_findings_do_not_call_service(proposal):
    args, finding, request, _, _ = proposal
    finding.waived = True
    autofix.propose(args, [finding], True)
    request.assert_not_called()


def test_missing_license_does_not_call_service(proposal):
    args, finding, request, _, _ = proposal
    args.license_key = ""
    autofix.propose(args, [finding], True)
    request.assert_not_called()


def test_pipeline_publishes_proposals_without_changing_blocking_verdict(proposal, monkeypatch):
    from tfpdf.cli import pipeline
    from tfpdf.cli.config import Config

    args, finding, _, _, _ = proposal
    monkeypatch.setattr(
        pipeline, "collect_findings", lambda *_: pipeline.CollectedScan(findings=[finding])
    )
    monkeypatch.setattr(pipeline, "apply_waivers", lambda findings, *_: findings)
    monkeypatch.setattr(pipeline, "report_usage", lambda *_: False)
    publish = Mock()
    monkeypatch.setattr(pipeline, "_publish_reports", publish)
    assert pipeline.execute_scan(args, Config(), True) == 1
    assert publish.call_args.args[2][0].fix is not None
    assert publish.call_args.args[3] is True


def test_server_refusal_preserves_existing_fix(proposal):
    from tfpdf._httpjson import HTTPError
    from tfpdf.report.finding import Fix

    args, finding, request, source, _ = proposal
    original_fix = Fix(2, 2, ["  force_destroy = false"])
    finding.fix = original_fix
    request.side_effect = HTTPError("403 Growth plan required")
    autofix.propose(args, [finding], True)
    assert finding.fix is original_fix
    assert (autofix.Path(args.repo_dir) / "main.tf").read_bytes() == source


def test_the_hosted_request_carries_the_region(proposal):
    args, finding, request, _, _ = proposal
    autofix.propose(args, [finding], True)
    assert request.call_args.args[3]["region"] == "us"

    args.autofix_region = "eu"
    autofix.propose(args, [finding], True)
    assert request.call_args.args[3]["region"] == "eu"


def test_the_region_option_accepts_only_us_and_eu():
    assert build_parser().parse_args(["--autofix-region", "eu"]).autofix_region == "eu"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--autofix-region", "ap"])


@pytest.fixture
def own_model(proposal, monkeypatch):
    """The proposal, pointed at the customer's own model endpoint."""
    args, finding, request, source, corrected = proposal
    args.autofix_endpoint = "https://llm.internal/v1/"
    args.autofix_model = "qwen-coder"
    monkeypatch.setenv("TFPDF_AUTOFIX_ENDPOINT_KEY", "endpoint-token")
    entitlement = Mock(return_value={"autofix": True})
    monkeypatch.setattr(autofix, "get_json", entitlement)
    request.return_value = {"choices": [{"message": {"content": corrected}}]}
    return args, finding, request, entitlement, source, corrected


def test_the_own_model_gets_the_code_and_the_service_only_the_key(own_model):
    args, finding, request, entitlement, source, corrected = own_model

    autofix.propose(args, [finding], True)

    assert entitlement.call_args.args == (
        "https://api.tfpredeployfirewall.com/v1/autofix/entitlement",
        {"Authorization": "Bearer test-key"},
    )
    [call] = request.call_args_list
    assert call.args[1] == "https://llm.internal/v1/chat/completions"
    assert call.args[2] == {"Authorization": "Bearer endpoint-token"}
    payload = call.args[3]
    assert payload["model"] == "qwen-coder"
    assert source.decode() in payload["messages"][1]["content"]
    assert finding.suggestion == corrected
    assert finding.fix.note.startswith("Proposal from your model")


def test_a_plan_without_auto_fix_never_reaches_the_own_model(own_model):
    from tfpdf._httpjson import HTTPError

    args, finding, request, entitlement, _, _ = own_model
    entitlement.side_effect = HTTPError("403 an active Starter, Growth or Scale plan is required")

    autofix.propose(args, [finding], True)

    request.assert_not_called()
    assert finding.fix is None


def test_the_own_model_needs_a_model_name(own_model, capsys):
    args, finding, request, entitlement, _, _ = own_model
    args.autofix_model = ""

    autofix.propose(args, [finding], True)

    request.assert_not_called()
    entitlement.assert_not_called()
    assert "--autofix-model" in capsys.readouterr().err


def test_one_fence_around_the_answer_is_removed(own_model):
    args, finding, request, _, _, corrected = own_model
    request.return_value = {"choices": [{"message": {"content": f"```hcl\n{corrected}```"}}]}

    autofix.propose(args, [finding], True)

    assert finding.suggestion.strip() == corrected.strip()


@pytest.mark.parametrize(
    "response",
    [{}, {"choices": []}, {"choices": [{"message": {"content": None}}]}, "text"],
)
def test_an_answer_outside_the_chat_format_leaves_the_file(own_model, response):
    args, finding, request, _, _, _ = own_model
    request.return_value = response

    autofix.propose(args, [finding], True)

    assert finding.fix is None


def test_a_plain_http_endpoint_is_named_in_a_warning(own_model, capsys):
    args, finding, _, _, _, _ = own_model
    args.autofix_endpoint = "http://llm.internal/v1"

    autofix.propose(args, [finding], True)

    assert "is not HTTPS" in capsys.readouterr().err
