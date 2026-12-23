"""Declarative rule format, independent of parser and report types.

Rules select predicates from a fixed vocabulary; they cannot execute code.
Patterns use re.search rather than re.match to preserve unanchored matching.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

#: The rule-pack format this binary understands. A pack declaring a newer
#: version is refused rather than partially interpreted: a rule whose semantics
#: the reader does not implement is a rule that silently matches nothing, which
#: looks exactly like a clean scan.
FORMAT_VERSION = 1

#: The only value `extends:` accepts today.
EXTENDS_BUILTIN = "builtin"

VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})

#: How much evidence stands behind a rule, and therefore whether its findings may block a merge.
#:   experimental — reported, never blocks; no benchmark evidence yet
#:   validated    — meets its benchmark acceptance criteria; blocks only when opted into
#:   stable       — validated and enforced by default
#: See docs/benchmark.md for the acceptance criteria.
VALID_MATURITIES = ("experimental", "validated", "stable")

VALID_SCOPES = frozenset({"attribute", "block_attribute", "any_attribute", "resource_name"})

#: Only the one action, because it is the only one a declarative rule can
#: currently reach: every declarative scope resolves to an attribute, and an
#: attribute has a line to overwrite but no block header to insert beneath.
#: Block insertion exists as a primitive (missing_lifecycle writes a whole
#: lifecycle block with it) and stays compiled until a scope that can address a
#: block header exists. Listing it here before then would let a pack ask for a
#: fix that silently never appears.
VALID_FIX_ACTIONS = frozenset({"replace_attr_line"})


class RulePackError(ValueError):
    """An invalid or unreadable rule pack. Reject partial loading to avoid reporting a misleading
    clean scan.
    """


@dataclass(slots=True)
class Fix:
    """An exact replacement offered with a finding."""

    #: Names the compiled source-surgery primitive. The text has to reproduce
    #: the surrounding lines byte for byte, which is why this is a named
    #: operation rather than anything the YAML spells out itself.
    #:   replace_attr_line — swap the matched attribute's line
    #:   insert_into_block — add lines just inside a block header
    action: str = ""
    #: The replacement or inserted text, templated.
    lines: list[str] = field(default_factory=list)
    #: Shown with the suggestion, for the part applying it does not do. A fix
    #: that leaves the tree in a state the author did not expect has to say so.
    note: str = ""
    #: Withholds the fix when the value was reached through a variable or local
    #: rather than written inline. The line under the finding is then already
    #: correct and rewriting it would fix nothing while looking like it had.
    skip_when_resolved: bool = False


@dataclass(slots=True)
class Match:
    """Declarative conditions, all of which must match. Validation rejects an empty Match."""

    #: Selects what is walked:
    #:   attribute       — a resource's top-level attributes
    #:   block_attribute — attributes inside nested blocks
    #:   any_attribute   — both
    #:   resource_name   — the resource's local name (the second label)
    scope: str = ""

    #: Restricts to resource / data / module blocks. Empty means any.
    kinds: list[str] = field(default_factory=list)
    #: Exact provider type names; empty means any.
    resource_types: list[str] = field(default_factory=list)
    #: Restricts which nested blocks are walked; empty means all.
    block_types: list[str] = field(default_factory=list)
    #: Provider type names the rule never applies to.
    skip_resource_types: list[str] = field(default_factory=list)
    #: Skips a resource when any of these top-level attributes is set to exactly this literal
    #: value, such as `type = "egress"` on a security group rule.
    skip_when_attribute_equals: dict[str, str] = field(default_factory=dict)
    #: Skips a resource when any of these top-level arguments certainly has a value, whatever it
    #: is, such as `replicate_source_db` on a database that is a replica. One that may be null,
    #: because a variable sets it, does not count.
    skip_when_attribute_set: list[str] = field(default_factory=list)
    #: Skips a nested attribute when a block enclosing it has one of these attributes set to
    #: exactly this literal value, such as `effect = "Deny"` on a policy statement.
    skip_when_block_attribute_equals: dict[str, str] = field(default_factory=dict)
    #: Skips a nested attribute when a block enclosing it contains a block of one of these
    #: types, such as a `condition` block in a policy statement.
    skip_when_block_contains: list[str] = field(default_factory=list)
    #: Skips a nested attribute when a block around it is of one of these types, such as
    #: `secret_key_ref`, whose `secret` argument names a secret instead of holding one.
    skip_when_inside_block_types: list[str] = field(default_factory=list)
    #: Skips an attribute of an aws_iam_policy_document statement when another statement of
    #: the document denies the same actions on the same resources to every caller outside a
    #: VPC endpoint, a network, an account or an organization.
    skip_when_denied_to_other_callers: bool = False
    #: Skips an aws_iam_policy_document used only where a policy limits what other policies
    #: grant, such as a VPC endpoint policy or a service control policy.
    skip_documents_that_grant_nothing: bool = False
    #: Skips a resource when it has a top-level block of one of these types, such as a `deny`
    #: block on a firewall rule: the same source range then closes the network instead of
    #: opening it.
    skip_when_resource_contains: list[str] = field(default_factory=list)
    #: Matches only a resource whose named top-level arguments have literal values matching
    #: these regular expressions, such as `setting_id = "ssl"` on a Cloudflare zone setting:
    #: the `value` the rule examines means something only for that setting.
    only_when_attribute_matches: dict[str, str] = field(default_factory=dict)
    #: Matches a nested attribute only when the block or object holding it has named
    #: arguments with literal values matching these regular expressions, such as a Helm
    #: `set` entry whose `name` is a password key.
    only_when_block_attribute_matches: dict[str, str] = field(default_factory=dict)

    attr_names: list[str] = field(default_factory=list)
    attr_name_matches: str = ""
    attr_name_not_matches: str = ""
    attr_name_contains: str = ""

    #: Requires the value to be statically known. A non-literal is an
    #: expression the scanner cannot evaluate, and guessing at one is how a
    #: rule earns a reputation for false positives.
    literal: bool | None = None
    min_length: int = 0

    value_matches: str = ""
    value_contains: str = ""
    value_not_one_of: list[str] = field(default_factory=list)

    # Reject whole values that are public by shape before unanchored patterns inspect
    # substrings.
    value_not_public: bool = False
    #: Skips a value written to be replaced (REPLACE ME, changeme, dummy-..., *EXAMPLE*): a
    #: placeholder in source is not a leaked secret.
    value_not_placeholder: bool = False
    #: Skips a readable text written in base64, such as a startup script.
    value_not_encoded_text: bool = False

    #: Also judges the pieces of text written in a value that cannot be evaluated as a whole, such
    #: as a script with one interpolation. For patterns that recognize a secret on its own.
    judge_written_text: bool = False

    #: Applies to scope: resource_name.
    name_matches: str = ""

    #: Names a predicate applied to the substring `value_matches` found, not to
    #: the whole value: the point is to judge the candidate the regex picked
    #: out. This is what separates a 40-character secret from a 40-character
    #: file path.
    confirm: str = ""

    #: Names a predicate applied to the whole value, for detectors that are a
    #: measurement rather than a shape.
    predicate: str = ""

    # Compiled once at load, so the evaluator never recompiles per file.
    attr_name_re: re.Pattern[str] | None = field(default=None, repr=False)
    attr_name_not_re: re.Pattern[str] | None = field(default=None, repr=False)
    value_re: re.Pattern[str] | None = field(default=None, repr=False)
    name_re: re.Pattern[str] | None = field(default=None, repr=False)

    def has_attr_condition(self) -> bool:
        return bool(
            self.attr_names
            or self.attr_name_matches
            or self.attr_name_not_matches
            or self.attr_name_contains
            or self.literal is not None
            or self.min_length > 0
            or self.value_matches
            or self.value_contains
            or self.value_not_one_of
            or self.predicate
        )

    def validate(self) -> None:
        if self.scope not in VALID_SCOPES:
            raise RulePackError(
                "match scope must be one of attribute/block_attribute/any_attribute/"
                f"resource_name, got {self.scope!r}"
            )
        if self.scope == "resource_name" and not self.name_matches:
            raise RulePackError("scope resource_name needs name_matches")
        if self.scope != "resource_name" and not self.has_attr_condition():
            raise RulePackError(
                "an attribute-scoped rule needs at least one condition — a match block "
                "with none would flag every attribute in the repository"
            )
        if self.confirm and not self.value_matches:
            raise RulePackError(
                "confirm applies to the text value_matches found, so value_matches is "
                "required with it"
            )

        self.attr_name_re = _compile_opt(self.attr_name_matches, "attr_name_matches")
        self.attr_name_not_re = _compile_opt(self.attr_name_not_matches, "attr_name_not_matches")
        self.value_re = _compile_opt(self.value_matches, "value_matches")
        self.name_re = _compile_opt(self.name_matches, "name_matches")
        for field_name, conditions in (
            ("only_when_attribute_matches", self.only_when_attribute_matches),
            ("only_when_block_attribute_matches", self.only_when_block_attribute_matches),
        ):
            for name, pattern in conditions.items():
                _compile_opt(pattern, f"{field_name}.{name}")


@dataclass(slots=True)
class Rule:
    """A detector definition or metadata for a compiled detector."""

    id: str = ""
    category: str = ""
    severity: str = ""

    #: Names a compiled detector that owns this rule's traversal, for checks a
    #: declarative matcher cannot express: schema lookups, base versus head
    #: comparison, brace-matched source scanning. The rule still owns its
    #: severity, wording and documentation — only the walk is code.
    #:
    #: Empty means the rule is fully declarative and `match` drives it.
    engine: str = ""

    #: Ties ordered alternatives together. Within one group the first rule to
    #: match a given location wins and the rest are skipped, which is how a
    #: specific credential format takes precedence over the generic entropy
    #: fallback that would otherwise also fire on it.
    group: str = ""

    #: The human-readable name of what matched ("JWT token"), substituted into
    #: messages as {label} and returned by the exported value-matching helpers.
    label: str = ""

    match: Match | None = None

    message: str = ""
    suggestion: str = ""
    fix: Fix | None = None

    #: Engine-specific settings. Kept as strings so the format has one scalar
    #: type and no schema-per-engine.
    params: dict[str, str] = field(default_factory=dict)

    #: One of VALID_MATURITIES. Only a stable rule blocks a merge by default; the others report
    #: and wait for evidence. Defaults to stable so that an external pack written before this
    #: field existed keeps blocking exactly as it did.
    maturity: str = "stable"

    #: Switches one rule off. Only meaningful in a pack that extends another —
    #: it is how you turn off a single built-in detector without disowning the
    #: rest of its category, which is all `ignore_rules:` in the config can do.
    #: Disabling the whole of tutorial_pattern to silence one over-eager format
    #: would take the credential detection with it.
    disabled: bool = False

    def validate(self) -> None:
        if not self.id:
            raise RulePackError("id is required")
        # A disabling entry names a rule and nothing else — demanding a
        # category and a severity for something being switched off would mean
        # copying fields nobody reads, which then rot against the rule they
        # shadow. Merge drops these before the merged pack is validated.
        if self.disabled:
            return
        if not self.category:
            raise RulePackError("category is required")
        if self.severity not in VALID_SEVERITIES:
            raise RulePackError(
                f"severity must be one of low/medium/high/critical, got {self.severity!r}"
            )
        if self.maturity not in VALID_MATURITIES:
            raise RulePackError(
                f"maturity must be one of experimental/validated/stable, got {self.maturity!r}"
            )
        if not self.engine and self.match is None:
            raise RulePackError("a rule needs either an engine or a match block")
        if self.engine and self.match is not None:
            raise RulePackError(
                "engine and match are mutually exclusive — a compiled engine owns its own traversal"
            )
        if self.match is not None and not self.message:
            raise RulePackError("message is required")
        if self.match is not None:
            self.match.validate()
        if self.fix is not None:
            if self.match is None:
                raise RulePackError("fix is only meaningful on a declarative rule")
            if self.fix.action not in VALID_FIX_ACTIONS:
                raise RulePackError(
                    "fix action must be replace_attr_line or insert_into_block, got "
                    f"{self.fix.action!r}"
                )
            if not self.fix.lines:
                raise RulePackError("fix has no lines")


@dataclass(slots=True)
class CategoryDoc:
    """A category's standalone explanation for code-scanning alerts and docs/rules.md."""

    category: str = ""
    title: str = ""
    full_description: str = ""
    markdown: str = ""


class Pack:
    """A complete ruleset loaded from YAML."""

    __slots__ = ("_by_cat", "_by_group", "_by_id", "_groups", "docs", "extends", "rules", "version")

    def __init__(
        self,
        version: int = 0,
        extends: str = "",
        rules: list[Rule] | None = None,
        docs: list[CategoryDoc] | None = None,
    ) -> None:
        self.version = version
        #: When set to "builtin", layers this pack on top of the one compiled
        #: into the scanner instead of replacing it: rules whose id already
        #: exists are overridden, new ids are added, everything else inherited.
        #:
        #: It exists because the two things people want are opposites. Adding
        #: an org's own rule must not silently drop the built-in ones.
        #: Correcting a built-in rule that misfires must be possible at all,
        #: which an add-only mechanism cannot do. Overriding by id is both, and
        #: it means a pack that changes one severity is four lines rather than
        #: a fork of the whole file.
        self.extends = extends
        self.rules: list[Rule] = rules or []
        #: Keyed by category rather than by rule because that is the
        #: granularity a reader meets it at: a code-scanning alert page shows
        #: one explanation per category, and the seven credential-format
        #: detectors all report as tutorial_pattern. Attaching prose per rule
        #: would mean seven copies of the same page, or an arbitrary rule
        #: owning it.
        self.docs: list[CategoryDoc] = docs or []

        self._by_id: dict[str, Rule] = {}
        self._by_group: dict[str, list[Rule]] = {}
        self._by_cat: dict[str, CategoryDoc] = {}
        self._groups: list[str] = []

    # --- lookups ----------------------------------------------------------

    def by_id(self, rule_id: str) -> Rule | None:
        return self._by_id.get(rule_id)

    def group(self, name: str) -> list[Rule]:
        """Return a named group's members in pack order."""
        return self._by_group.get(name, [])

    def group_names(self) -> list[str]:
        """Return group names in first-appearance order."""
        return list(self._groups)

    def ungrouped(self) -> list[Rule]:
        """Return ungrouped rules in pack order."""
        return [r for r in self.rules if not r.group]

    def categories(self) -> list[str]:
        """Return categories in first-appearance order."""
        out: list[str] = []
        seen: set[str] = set()
        for r in self.rules:
            if r.category not in seen:
                seen.add(r.category)
                out.append(r.category)
        return out

    def docs_for(self, category: str) -> CategoryDoc | None:
        return self._by_cat.get(category)

    def documented_categories(self) -> list[CategoryDoc]:
        """Return documented categories in pack order, matching generated documentation order."""
        return list(self.docs)

    def require_ids(self, *ids: str) -> None:
        """Require rule IDs referenced by compiled helpers so renames cannot silently disable
        detection.
        """
        missing = [i for i in ids if i not in self._by_id]
        if missing:
            raise RulePackError(
                "rule pack is missing ids the scanner reads by name: " + ", ".join(missing)
            )

    # --- validation -------------------------------------------------------

    def index(self) -> None:
        """Validate rules and build indexes. Both loaded and merged packs use the same checks."""
        self._by_id = {}
        self._by_group = {}
        self._by_cat = {}
        self._groups = []

        for i, d in enumerate(self.docs):
            if not d.category:
                raise RulePackError(f"docs {i}: category is required")
            if d.category in self._by_cat:
                raise RulePackError(f"docs {i}: duplicate category {d.category!r}")
            self._by_cat[d.category] = d

        for i, r in enumerate(self.rules):
            try:
                r.validate()
            except RulePackError as exc:
                raise RulePackError(f"rule {i} ({r.id}): {exc}") from exc
            if r.id in self._by_id:
                raise RulePackError(f"rule {i}: duplicate id {r.id!r}")
            self._by_id[r.id] = r
            if r.group:
                if r.group not in self._by_group:
                    self._groups.append(r.group)
                self._by_group.setdefault(r.group, []).append(r)

        # Alternatives only take precedence over one another if they are
        # looking at the same thing. A group whose members walk different
        # scopes would have first-match-wins semantics that depend on which
        # rule happened to see a location first.
        for name, members in self._by_group.items():
            scope = ""
            for r in members:
                if r.match is None:
                    raise RulePackError(
                        f"rule {r.id!r}: a grouped rule must be declarative (group {name!r})"
                    )
                if not scope:
                    scope = r.match.scope
                    continue
                if r.match.scope != scope:
                    raise RulePackError(
                        f"group {name!r} mixes scopes ({scope} and {r.match.scope}) — "
                        "first-match-wins is only meaningful between rules that examine "
                        "the same location"
                    )


def _compile_opt(pattern: str, field_name: str) -> re.Pattern[str] | None:
    if not pattern:
        return None
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise RulePackError(f"{field_name}: {exc}") from exc


def _as_str_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


def _match_from_dict(d: dict[str, Any]) -> Match:
    return Match(
        scope=str(d.get("scope", "")),
        kinds=_as_str_list(d.get("kinds")),
        resource_types=_as_str_list(d.get("resource_types")),
        block_types=_as_str_list(d.get("block_types")),
        skip_resource_types=_as_str_list(d.get("skip_resource_types")),
        skip_when_attribute_equals={
            str(name): str(value)
            for name, value in (d.get("skip_when_attribute_equals") or {}).items()
        },
        skip_when_attribute_set=_as_str_list(d.get("skip_when_attribute_set")),
        skip_when_block_attribute_equals={
            str(name): str(value)
            for name, value in (d.get("skip_when_block_attribute_equals") or {}).items()
        },
        skip_when_block_contains=_as_str_list(d.get("skip_when_block_contains")),
        skip_when_inside_block_types=_as_str_list(d.get("skip_when_inside_block_types")),
        skip_when_denied_to_other_callers=bool(d.get("skip_when_denied_to_other_callers", False)),
        skip_documents_that_grant_nothing=bool(d.get("skip_documents_that_grant_nothing", False)),
        skip_when_resource_contains=_as_str_list(d.get("skip_when_resource_contains")),
        only_when_attribute_matches={
            str(name): str(value)
            for name, value in (d.get("only_when_attribute_matches") or {}).items()
        },
        only_when_block_attribute_matches={
            str(name): str(value)
            for name, value in (d.get("only_when_block_attribute_matches") or {}).items()
        },
        attr_names=_as_str_list(d.get("attr_names")),
        attr_name_matches=str(d.get("attr_name_matches", "")),
        attr_name_not_matches=str(d.get("attr_name_not_matches", "")),
        attr_name_contains=str(d.get("attr_name_contains", "")),
        literal=d.get("literal"),
        min_length=int(d.get("min_length", 0) or 0),
        value_matches=str(d.get("value_matches", "")),
        value_contains=str(d.get("value_contains", "")),
        value_not_one_of=_as_str_list(d.get("value_not_one_of")),
        value_not_public=bool(d.get("value_not_public", False)),
        value_not_placeholder=bool(d.get("value_not_placeholder", False)),
        value_not_encoded_text=bool(d.get("value_not_encoded_text", False)),
        judge_written_text=bool(d.get("judge_written_text", False)),
        name_matches=str(d.get("name_matches", "")),
        confirm=str(d.get("confirm", "")),
        predicate=str(d.get("predicate", "")),
    )


def _fix_from_dict(d: dict[str, Any]) -> Fix:
    return Fix(
        action=str(d.get("action", "")),
        lines=_as_str_list(d.get("lines")),
        note=str(d.get("note", "")),
        skip_when_resolved=bool(d.get("skip_when_resolved", False)),
    )


def _rule_from_dict(d: dict[str, Any]) -> Rule:
    match_d = d.get("match")
    fix_d = d.get("fix")
    params = d.get("params") or {}
    return Rule(
        id=str(d.get("id", "")),
        category=str(d.get("category", "")),
        severity=str(d.get("severity", "")),
        engine=str(d.get("engine", "")),
        group=str(d.get("group", "")),
        label=str(d.get("label", "")),
        match=_match_from_dict(match_d) if isinstance(match_d, dict) else None,
        message=str(d.get("message", "")),
        suggestion=str(d.get("suggestion", "")),
        fix=_fix_from_dict(fix_d) if isinstance(fix_d, dict) else None,
        params={str(k): str(v) for k, v in params.items()},
        maturity=str(d.get("maturity", "stable") or "stable"),
        disabled=bool(d.get("disabled", False)),
    )


def load(data: bytes | str) -> Pack:
    """Parse and validate a whole pack, compiling regexes and checking enum values so invalid rules
    fail visibly.
    """
    try:
        raw = yaml.safe_load(data)
    except yaml.YAMLError as exc:
        raise RulePackError(f"parsing rule pack: {exc}") from exc

    if not isinstance(raw, dict):
        raise RulePackError("rule pack is not a mapping")

    version = int(raw.get("version", 0) or 0)
    if version == 0:
        raise RulePackError("rule pack has no version field")
    if version > FORMAT_VERSION:
        raise RulePackError(
            f"rule pack declares format version {version} but this binary understands "
            f"{FORMAT_VERSION} — upgrade the scanner rather than running it against a "
            "pack it can only partly read"
        )

    extends = str(raw.get("extends", "") or "")
    if extends and extends != EXTENDS_BUILTIN:
        raise RulePackError(f"extends must be {EXTENDS_BUILTIN!r} or omitted, got {extends!r}")

    rules_raw = raw.get("rules") or []
    if not rules_raw:
        raise RulePackError("rule pack declares no rules")

    docs_raw = raw.get("docs") or []
    pack = Pack(
        version=version,
        extends=extends,
        rules=[_rule_from_dict(r) for r in rules_raw],
        docs=[
            CategoryDoc(
                category=str(d.get("category", "")),
                title=str(d.get("title", "")),
                full_description=str(d.get("full_description", "")),
                markdown=str(d.get("markdown", "")),
            )
            for d in docs_raw
        ],
    )
    pack.index()
    return pack
