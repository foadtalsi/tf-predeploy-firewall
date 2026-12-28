"""Run the scan from rule selection through result publication."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .. import (
    baseline,
    ignore,
    planjson,
    report,
    ruledef,
    rules,
    schema,
)
from ..report.finding import Finding, Severity
from ..rules import Rule, sprint
from ..rules.changedattrs import ChangedAttrKey
from . import pathcontext, terraformscan
from .config import Config, ConfigError, load_custom_rules
from .organizationrules import follow_organization_rules, with_locked_rules
from .orgpolicy import apply_waivers, report_usage


def _warn(message: str) -> None:
    print("tf-predeploy-firewall: " + message, file=sys.stderr)


def _die(message: str) -> int:
    _warn(message)
    return 2


def _wants_markdown_on_stdout(choice: str) -> bool:
    """In auto mode, use Markdown for redirected output and text for a terminal."""
    if choice == "markdown":
        return True
    if choice == "text":
        return False
    # NO_COLOR controls ANSI colors, not the output format.
    return not sys.stdout.isatty()


def blocked_by(findings: list[Finding], threshold: Severity | str) -> bool:
    """Block when an unaccepted finding from an enforced rule reaches the configured threshold."""
    return any(
        finding.severity.at_least(threshold)
        for finding in findings
        if not finding.waived and not finding.advisory
    )


def mark_findings_of_unenforced_rules(
    findings: list[Finding], pack: ruledef.Pack, enforce_rules: list[str]
) -> None:
    """Flag findings whose rule may not block: experimental rules never block, validated rules
    block only when named in `enforce_rules`, stable rules always may. A finding whose rule is not
    in the pack (custom rules, variable files) keeps blocking as before.
    """
    for finding in findings:
        rule = pack.by_id(finding.rule_name)
        if rule is None or rule.maturity == "stable":
            continue
        if rule.maturity == "validated" and rule.id in enforce_rules:
            continue
        finding.advisory = True


def warn_unenforceable_rules(pack: ruledef.Pack, enforce_rules: list[str]) -> None:
    """Explain an `enforce_rules` entry that cannot take effect, instead of ignoring it quietly."""
    for rule_id in enforce_rules:
        rule = pack.by_id(rule_id)
        if rule is None:
            _warn(f"enforce_rules names {rule_id!r}, which is not a rule in the active pack")
        elif rule.maturity == "experimental":
            _warn(
                f"enforce_rules names {rule_id!r}, an experimental rule — it has no benchmark "
                "evidence yet and never blocks. Override its maturity in a rule pack that "
                "extends the built-in one to enforce it anyway."
            )


def load_ruleset(path: str) -> list[Rule]:
    """Load built-in or external rules. External rules replace built-ins unless extends: builtin is
    set.
    """
    return rules.from_pack(load_rule_pack(path))


def load_rule_pack(path: str) -> ruledef.Pack:
    """Load the built-in pack, or an external pack that replaces it or, with extends: builtin,
    is layered over it.
    """
    if not path:
        return rules.builtin_pack()

    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise ConfigError(f"reading rule pack: {exc}") from exc
    try:
        pack = ruledef.load(data)
    except ruledef.RulePackError as exc:
        raise ConfigError(f"{path}: {exc}") from exc

    # `extends: builtin` layers the pack over the shipped rules instead of
    # replacing them. Both outcomes are announced, because both are easy to get
    # wrong in a way that runs perfectly and scans less than the author
    # believes.
    if pack.extends == ruledef.EXTENDS_BUILTIN:
        try:
            merged, merge_report = ruledef.merge(rules.builtin_pack(), pack)
            # Built here only to reject an engine this scanner does not have.
            rules.from_pack(merged)
        except ruledef.RulePackError as exc:
            raise ConfigError(f"{path}: {exc}") from exc
        _warn(f"rule pack {path} extends the built-in rules: {merge_report}")
        return merged

    try:
        ruleset = rules.from_pack(pack)
    except ruledef.RulePackError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    _warn(
        f"using rule pack {path} ({len(pack.rules)} definitions, {len(ruleset)} active) "
        "— the built-in rules are NOT in effect"
    )
    return pack


def prepare_offline_mode(arguments: argparse.Namespace) -> str:
    """Make a scan given --pack-file make no call to the hosted service.

    Return a refusal message for an option that cannot work offline, or "" to go on. A license
    key is dropped rather than refused: the same CI configuration often carries it, and the
    point of the option is that nothing leaves the machine.
    """
    if not arguments.pack_file:
        return ""
    if arguments.autofix:
        return "--autofix needs the hosted service and cannot run with --pack-file"
    if arguments.post_comment:
        _warn(
            "--pack-file: no pull request comment is posted, since posting one is a network "
            "call; write the report with --format or --sarif-output and publish it from the "
            "pipeline"
        )
        arguments.post_comment = False
    if arguments.license_key:
        _warn(
            "--pack-file: the license key is ignored, and this scan makes no call to the "
            "hosted service (no usage reporting, waivers or history)"
        )
        arguments.license_key = ""
    return ""


def load_knowledge_base_from_files(pack_files: list[str]) -> schema.KnowledgeBase:
    """Overlay verified signed packs on the embedded packs, without any network access.

    A file that cannot be trusted, or has expired, is named on stderr and its provider stays on
    the embedded pack: the scan still runs, as it does online when a pack is unavailable.
    """
    from ..licensing import signedpack

    overlays: list[bytes] = []
    for pack_file in pack_files:
        try:
            pack = signedpack.read_signed_pack(Path(pack_file))
        except signedpack.SignedPackError as exception:
            _warn(f"signed pack not used ({exception}) — coverage falls back to the embedded pack")
            continue
        days_left = (pack.expires_at - datetime.now(UTC)).days
        _warn(
            f"using the signed {pack.provider} pack issued to {pack.issued_to}, valid until "
            f"{pack.expires_at.date().isoformat()}"
            + (f" ({days_left} days left)" if days_left < 14 else "")
        )
        overlays.append(pack.data)

    knowledge_base, load_errors = schema.load_with(*overlays)
    for load_error in load_errors:
        _warn(f"signed pack rejected ({load_error}) — coverage falls back to the embedded pack")
    return knowledge_base


def load_knowledge_base(
    license_key: str, api_base: str, providers: list[str]
) -> schema.KnowledgeBase:
    """Overlay paid schema packs on embedded packs, warning and retaining available coverage on
    failure.
    """
    if not license_key or not providers:
        return schema.load()

    from .. import licensing

    client = licensing.new_client(license_key, api_base)
    overlays = []
    for provider in providers:
        pack, exception = client.fetch_rule_pack(provider)
        if pack is None:
            _warn(
                f"extended {provider} rule pack unavailable ({exception}) — {provider} "
                "coverage falls back to the embedded pack"
            )
            continue
        if exception is not None:
            # A pack was still produced, so coverage is intact — say that
            # plainly rather than warning about coverage we didn't lose.
            _warn(
                f"could not reach the rule pack service ({exception}) — using the cached "
                f"extended {provider} pack, coverage is unchanged"
            )
        elif pack.from_cache:
            _warn(f"using the cached extended {provider} rule pack")
        overlays.append(pack.reader())

    knowledge_base, load_errors = schema.load_with(*overlays)
    for load_error in load_errors:
        _warn(
            f"extended rule pack rejected ({load_error}) — that provider's coverage falls back "
            "to the embedded pack"
        )
    return knowledge_base


@dataclass(slots=True)
class CollectedScan:
    """What a scan found, and which resources it could not check against a schema."""

    findings: list[Finding]
    unchecked: report.UncheckedResources = field(default_factory=report.UncheckedResources)
    notes: list[str] = field(default_factory=list)
    suppressed_count: int = 0


def execute_scan(
    args: argparse.Namespace, config: Config, post_comment: bool, notes: Sequence[str] = ()
) -> int:
    """Collect findings, apply accepted risks, decide whether to block, and publish results.
    `notes` are printed with those of the scan."""
    if args.license_key:
        config, rule_notes = follow_organization_rules(
            config, args.license_key, args.license_api_base, args.repo_name
        )
        notes = [*notes, *rule_notes]
    collected = collect_findings(args, config)
    collected.notes[:0] = notes
    findings = collected.findings
    if args.write_baseline:
        return _write_baseline(args.write_baseline, findings)

    findings = _apply_baseline(args.baseline, findings, args, config.locked_categories)
    if args.license_key:
        findings = apply_waivers(findings, args.license_key, args.license_api_base, args.repo_name)

    blocked = blocked_by(findings, config.block_threshold)
    if args.license_key and report_usage(
        args.license_key, args.license_api_base, findings, blocked, args.repo_name
    ):
        # A quota refusal prevents recording, but reports and comments still publish. Findings
        # alone determine the verdict.
        _warn(
            "this scan was not recorded against your plan — the report below is "
            "complete, and the exit code depends only on the findings"
        )

    if args.autofix:
        from .autofix import propose

        propose(args, findings, post_comment)

    if getattr(args, "show_suppressed", False) and collected.suppressed_count > 0:
        _warn(
            f"{collected.suppressed_count} finding(s) suppressed by inline or config ignore rules"
        )
    if getattr(args, "redact", False):
        _redact_findings(findings)

    _publish_reports(
        args,
        config,
        findings,
        blocked,
        post_comment,
        collected.unchecked,
        collected.notes,
        collected.suppressed_count,
    )
    return 1 if blocked else 0


def collect_findings(arguments: argparse.Namespace, config: Config) -> CollectedScan:
    """Scan source and optional plan input before applying accepted risks."""
    mode = terraformscan.Mode(
        staged=bool(arguments.staged),
        uncommitted=bool(arguments.uncommitted),
        full_repo=bool(arguments.full_repo_scan),
        base_ref=arguments.base_ref,
        head_ref=arguments.head_ref,
        uncommitted_against=getattr(arguments, "uncommitted_against", "") or "HEAD",
    )

    # The diff runs before the knowledge base loads, because which extended
    # packs are worth fetching depends on which providers the changed files
    # actually use — fetching an Azure pack to scan an AWS repo would be a
    # network round trip spent on nothing.
    changed_files = terraformscan.changed_terraform(arguments.repo_dir, mode)

    from .providers import resolve_providers, warn_uncovered_providers

    if arguments.pack_file:
        knowledge_base = load_knowledge_base_from_files(arguments.pack_file)
    else:
        knowledge_base = load_knowledge_base(
            arguments.license_key,
            arguments.license_api_base,
            resolve_providers(arguments.providers, changed_files),
        )
    coverage = knowledge_base.coverage()
    provider_summary = ", ".join(
        f"{provider.name} {provider.version}".strip() for provider in coverage.providers
    )
    # `sprint`, not an f-string: Go prints the pack list with %v, which reads
    # "[aws-base azurerm-base]". Python's repr would write
    # "['aws-base', 'azurerm-base']", and the two builds would differ on the one
    # line an operator greps to see what coverage a scan actually had.
    _warn(
        f"rule packs {sprint(coverage.packs)} ({provider_summary}; "
        f"{coverage.resource_types} resource types)"
    )
    warn_uncovered_providers(changed_files, coverage)

    rule_pack = load_rule_pack(arguments.rules)
    if arguments.rules and config.locked_categories:
        rule_pack = with_locked_rules(rule_pack, config.locked_categories)
    warn_unenforceable_rules(rule_pack, config.enforce_rules)
    ruleset = rules.from_pack(rule_pack)

    custom_rule_set = load_custom_rules(arguments.config)
    if custom_rule_set is not None:
        ruleset = [*ruleset, custom_rule_set.as_engine_rule()]

    result = rules.run(
        changed_files,
        knowledge_base,
        ruleset,
        rules.RunOptions(
            global_ignore=list(config.ignore_rules),
            locked_categories=list(config.locked_categories),
            accept_provider_version_mismatch=list(config.accept_provider_version_mismatch),
            # Lets the engine read each scanned file's directory to resolve
            # `var.x` and `local.y` — a credential one indirection away is the
            # common case, not the exotic one.
            repo_dir=arguments.repo_dir,
            contextual_severity=config.contextual_severity,
            companion_files=terraformscan.companion_files(arguments.repo_dir, mode),
        ),
    )
    findings = list(result.findings)

    # Explain missing schema coverage so silence is not mistaken for a clean result.
    for note in result.notes:
        _warn(note)

    if arguments.plan_json:
        findings = _merge_plan_findings(
            arguments, config, findings, result.changed_attrs, knowledge_base
        )

    findings += ignore.apply(
        terraformscan.scan_terragrunt(arguments.repo_dir, mode, _warn), {}, config.ignore_rules
    )
    findings += ignore.apply(
        terraformscan.scan_tfvars(arguments.repo_dir, mode, _warn), {}, config.ignore_rules
    )
    findings = ignore.apply_path_rules(
        findings, config.ignore_path_rules(), config.locked_categories
    )

    if config.contextual_severity:
        pathcontext.adjust_for_path_context(
            findings, config.nonproduction_paths, config.production_paths
        )
    mark_findings_of_unenforced_rules(findings, rule_pack, config.enforce_rules)
    unchecked = report.UncheckedResources(
        resources_by_type=dict(result.unchecked_resources_by_type),
        licensed=bool(arguments.license_key or arguments.pack_file),
        first_location=result.first_unchecked_location,
    )
    return CollectedScan(
        findings=findings,
        unchecked=unchecked,
        notes=list(result.notes),
        suppressed_count=result.suppressed_count,
    )


def _merge_plan_findings(
    arguments: argparse.Namespace,
    config: Config,
    findings: list[Finding],
    changed_attrs: dict[str, set[ChangedAttrKey]],
    knowledge_base: schema.KnowledgeBase,
) -> list[Finding]:
    """Confirm replacements with the plan and remove duplicate static findings."""
    # A --plan-json that names a file we can't read or parse is fatal, not a
    # degraded scan: the operator asked for phase 2 explicitly, and silently
    # running phase 1 instead would report a clean plan nobody looked at.
    try:
        terraform_plan = planjson.load(arguments.plan_json)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    plan_findings = rules.run_plan_rules(
        arguments.plan_json,
        terraform_plan,
        changed_attrs,
        knowledge_base,
        rules.PlanRuleConfig(
            blast_radius_threshold=config.plan_blast_radius_threshold,
            global_ignore=list(config.ignore_rules),
        ),
    )
    # A confirmed replace from the real plan supersedes phase 1's ForceNew
    # heuristic for the same resource — drop the guess once we have
    # certainty, instead of reporting the same problem twice.
    findings = rules.deduplicate_force_new_against_plan(findings, plan_findings)
    findings += plan_findings

    return findings


def _write_baseline(path: str, findings: list[Finding]) -> int:
    """Save raw findings without persisting remote waivers in the baseline."""
    try:
        baseline.write(
            path,
            findings,
            datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
    except OSError as exc:
        return _die(str(exc))
    _warn(
        f"wrote {len(findings)} finding(s) to {path} — commit this "
        "file; they will no longer block a merge, and anything new will"
    )
    return 0


def _apply_baseline(
    path: str,
    findings: list[Finding],
    arguments: argparse.Namespace | None = None,
    locked_categories: Sequence[str] = (),
) -> list[Finding]:
    """Apply local acceptances and report stale baseline entries. A finding of a category the
    organization locks is only accepted by a dashboard waiver."""
    # A baseline that exists but can't be read is fatal rather than ignored:
    # silently enforcing on a repo that expected a baseline would block every PR
    # in it.
    try:
        accepted_baseline = baseline.load(path)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if accepted_baseline is not None:
        if (
            arguments is not None
            and getattr(arguments, "fail_on_baseline_change", False)
            and not getattr(arguments, "full_repo_scan", False)
            and getattr(arguments, "base_ref", "")
        ):
            _check_baseline_not_weakened(arguments, Path(path), accepted_baseline, findings)
        findings = accepted_baseline.apply(findings)
        kept = [
            finding
            for finding in findings
            if finding.waived and str(finding.category) in locked_categories
        ]
        for finding in kept:
            finding.waived = False
            finding.waiver_note = ""
        if kept:
            _warn(
                f"{len(kept)} finding(s) of baseline {path} still count: your organization does "
                "not let a repository accept their category. An administrator can waive them in "
                "the dashboard"
            )
        message = f"baseline {path} accepts {accepted_baseline.size()} finding(s)"
        if (stale_count := accepted_baseline.stale()) > 0:
            message += (
                f"; {stale_count} entr(y/ies) no longer match anything and can be pruned with "
                "--write-baseline"
            )
        _warn(message)
        if accepted_baseline.legacy:
            # Explain broad version 1 matching once and recommend regenerating the baseline.
            _warn(
                f"baseline {path} is in the older format, which did not record "
                "which rule each accepted finding came from. Several rules share a "
                "category, so an entry accepted for one of them also silences the "
                "others on the same resource — including findings you never saw. "
                "Regenerate it with --write-baseline to match exactly."
            )

    return findings


def _redact_findings(findings: list[Finding]) -> None:
    """Mask quoted values and raw tokens in finding messages for sensitive CI logs."""
    import re

    quoted = re.compile(r'"[^"\n]{2,}"')
    for finding in findings:
        if finding.rule_name in ("hardcoded_credential", "unparsable_file") or str(
            finding.category
        ) in ("tutorial_pattern", "incomplete_analysis"):
            finding.message = quoted.sub('"[REDACTED]"', finding.message)
            finding.suggestion = ""


def _publish_reports(
    arguments: argparse.Namespace,
    config: Config,
    findings: list[Finding],
    blocked: bool,
    post_comment: bool,
    unchecked: report.UncheckedResources | None = None,
    notes: list[str] | None = None,
    suppressed_count: int = 0,
) -> None:
    """Display the verdict and publish the requested report formats."""
    # The PR always receives Markdown; stdout selects JSON, Markdown, or terminal text.
    if arguments.format == "json":
        print(
            report.render_json(
                findings,
                config.block_threshold,
                blocked,
                unchecked=unchecked,
                notes=notes or (),
                suppressed_count=suppressed_count,
            ),
            end="",
        )
    elif _wants_markdown_on_stdout(arguments.format):
        print(report.render_markdown(findings, config.block_threshold, blocked, unchecked))
    else:
        print(
            report.render_terminal(findings, config.block_threshold, blocked, unchecked=unchecked)
        )

    if post_comment:
        # Loaded only to publish: a local scan never touches the GitHub or GitLab clients.
        from .forges import post_suggestions, post_to_pr, request_second_reviewer_if_critical

        try:
            post_to_pr(report.render_comment(findings, config.block_threshold, blocked, unchecked))
        except Exception as exc:
            if getattr(arguments, "require_report", False):
                raise ConfigError(f"failed to post PR comment: {exc}") from exc
            _warn(f"failed to post PR comment: {exc}")
        if config.suggestions or arguments.autofix:
            post_suggestions(findings)
        request_second_reviewer_if_critical(findings, config)

    if arguments.sarif_output:
        # Waived findings are excluded from SARIF entirely — a security tab is
        # for open issues, and an accepted finding isn't one; it stays visible in
        # the PR comment's waived section instead.
        try:
            Path(arguments.sarif_output).write_bytes(
                report.render_sarif(
                    [finding for finding in findings if not finding.waived], unchecked
                )
            )
        except OSError as exc:
            if getattr(arguments, "require_report", False):
                raise ConfigError(f"failed to write SARIF file: {exc}") from exc
            _warn(f"failed to write SARIF file: {exc}")

    if arguments.codequality_output:
        # GitLab's MR-widget counterpart to SARIF; the renderer skips waived
        # findings itself.
        try:
            Path(arguments.codequality_output).write_bytes(
                report.render_code_quality(findings, unchecked)
            )
        except OSError as exc:
            if getattr(arguments, "require_report", False):
                raise ConfigError(f"failed to write Code Quality report: {exc}") from exc
            _warn(f"failed to write Code Quality report: {exc}")


def _check_baseline_not_weakened(
    arguments: argparse.Namespace,
    baseline_file: Path,
    head_baseline: baseline.Baseline,
    findings: list[Finding],
) -> None:
    """Reject a PR that adds baseline entries accepting findings in this scan."""
    import tempfile

    from .. import diff

    repo_root = Path(arguments.repo_dir).resolve()
    try:
        relative = baseline_file.resolve().relative_to(repo_root).as_posix()
    except ValueError:
        return
    base_bytes = diff.show_file(arguments.repo_dir, arguments.base_ref, relative)
    base_keys: set[str] = set()
    base_legacy_keys: set[str] = set()
    if base_bytes is not None:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=True) as tmp:
            tmp.write(base_bytes)
            tmp.flush()
            try:
                base_baseline = baseline.load(tmp.name)
            except ValueError:
                return
        if base_baseline is not None:
            base_keys = set(base_baseline.by_key)
            base_legacy_keys = set(base_baseline.by_legacy_key)

    added_exact = {k: v for k, v in head_baseline.by_key.items() if k not in base_keys}
    added_legacy = {
        k: v for k, v in head_baseline.by_legacy_key.items() if k not in base_legacy_keys
    }
    if not added_exact and not added_legacy:
        return

    newly_accepted = 0
    for finding in findings:
        entry = baseline.Entry(
            category=str(finding.category),
            resource=finding.resource,
            file=finding.file,
            rule_name=finding.rule_name,
        )
        if entry.key() in added_exact or entry.legacy_key() in added_legacy:
            newly_accepted += 1
    if newly_accepted > 0:
        raise ConfigError(
            f"baseline {relative} was modified in this pull request to accept "
            f"{newly_accepted} finding(s) (--fail-on-baseline-change)"
        )
