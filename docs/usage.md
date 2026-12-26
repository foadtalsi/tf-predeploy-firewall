# Usage and configuration

[Back to README](../README.md)

This guide describes the current source on `main`. A feature newer than the release you
installed is missing from it; the [changelog](../CHANGELOG.md) says in which version each
change shipped, and `tf-predeploy-firewall --version` prints the one you run.

## Choose a scan mode

Run from the repository root, or pass `--repo-dir /path/to/repository`.

| Mode | Files inspected | Compared contents |
|---|---|---|
| Default | Files changed between Git refs | `origin/main` → `HEAD` outside CI; the target branch in supported CI |
| `--staged` | Staged changes | `HEAD` → index |
| `--uncommitted` | Staged, unstaged, and untracked changes | `HEAD` → working tree |
| `--full-repo-scan` | All supported files | Current contents; no historical replacement comparison |

The last three options are mutually exclusive. Ref scans require the base revision
to exist locally. Local staged and uncommitted scans do not publish PR comments.

When there are more than ten problems, the report names the ten to fix first: at the top of the
PR comment, at the end of the terminal output. A comment too long for the forge is shortened, and says
how many findings it leaves out; `--format json` always lists them all.

## Read the result

| Exit code | Meaning |
|---|---|
| `0` | No unaccepted finding reaches the blocking threshold |
| `1` | At least one unaccepted finding reaches the threshold |
| `2` | Invalid arguments, unreadable configuration, or another scan failure |

The default threshold is `high`. Severity order is `low`, `medium`, `high`, `critical`.
A baseline or hosted waiver accepts a finding without removing it from the report.
Suppression removes matching findings from the report entirely.

Only an enforced rule can block. Each rule has a maturity: `stable` rules are enforced,
`validated` rules are enforced when you name them in `enforce_rules`, and
`experimental` rules are reported but never block. The report marks a finding from a
rule that is not enforced. The [benchmark](benchmark.md) lists each rule's maturity
and the evidence behind it.

A file the scanner could not analyse is a finding, not a silent pass. A changed file
that does not parse is reported as `incomplete_analysis` at `high`, and blocks at the
default threshold, and so do a changed file that cannot be read (a symbolic link is
never followed). Files in JSON syntax (`.tf.json`, `.tofu.json`) are checked by the same rules
as HCL, without one-click fixes. A guard setting whose value cannot be
evaluated, such as `publicly_accessible = var.public` with no default, is reported as
`unresolved_value` at `low`. See the [rule reference](rules.md#incomplete_analysis).

A hosted quota refusal skips recording the scan but does not suppress reports or
change the findings-based exit code. Hosted-service failures produce warnings and
retain available local coverage.

Output is terminal text on a TTY and Markdown otherwise. Override it with
`--format text` or `--format markdown`. `NO_COLOR` disables color without changing
the format. Additional files can be written during the same scan:

```sh
tf-predeploy-firewall --full-repo-scan \
  --sarif-output findings.sarif \
  --codequality-output gl-code-quality.json
```

SARIF can be uploaded to GitHub Code Scanning. GitLab can ingest the Code Quality
file as an `artifacts:reports:codequality` artifact. Posting GitLab MR comments uses
`TFPDF_GITLAB_TOKEN` (preferred) or `GITLAB_TOKEN`, with the GitLab CI context.

### Resources not checked against a schema

The unknown-argument and ForceNew checks need the provider schema of a resource type. When a
scanned resource has a type the loaded packs do not describe, every report says how many
resources were not checked that way, and which types. Credential, open-CIDR and custom-rule
checks still ran on them. This is information: it never changes the exit code.

| Output | Where it appears |
|---|---|
| PR or MR comment | A footer after the findings, with the types in a collapsed list |
| Terminal | A last paragraph starting with `Note:` |
| stderr | A scan note |
| SARIF | `runs[0].invocations[0].toolExecutionNotifications`, level `note`, id `unchecked_resources`, with `properties.resourcesByType`. It is not a result, so it never opens a code scanning alert |
| Code Quality | One issue with severity `info` and `check_name` `unchecked_resources`, at the first unchecked resource. Its fingerprint stays the same when the counts change |

Without a license key, the PR comment, terminal and SARIF text also link to the trial of the
full provider schemas.

### Provider versions

Each pack describes one provider release: the scan's first log line names it (for example
`cloudflare 5.29.0`). The version a directory uses is read from `required_providers`, from the
`version` of its `provider` blocks and from `.terraform.lock.hcl`; a local module also follows the
root module that calls it. When that excludes the pack's release, the unknown-argument and ForceNew findings for that provider are dropped with a
warning rather than judged against a schema the repository does not use; every other rule
still runs. This matters most for Cloudflare, whose v5 provider renamed and restructured most
resources: a repository on v4 should pin `version = "~> 4.0"`. A constraint such as
`>= 4.0` allows v5, so `terraform init` installs v5 and v4 arguments are reported, as
Terraform itself would reject them.

Dropping those findings is never silent: the scan reports a `schema_version_mismatch` finding.
It blocks when the change under review sets the version, which would otherwise be a way to switch
the checks off, and only informs when the version was already there. When the version is right,
for a repository that stays on Cloudflare v4 for instance, accept it in the configuration:

```yaml
accept_provider_version_mismatch: [cloudflare]
```

### Where values come from

A rule judges the value an attribute will have, which is often not written on its line. The
scanner follows a reference to:

- the variable's `default`;
- in a root module, the variable files Terraform loads without being asked:
  `terraform.tfvars`, `terraform.tfvars.json`, then `*.auto.tfvars` and
  `*.auto.tfvars.json` in name order, each overriding the one before;
- a `local`, including one built from variables or other locals;
- for a module called with a local `source` (`./modules/db`, `../shared/network`), the value
  each `module` block passes. The module is checked once per call, and a finding that only one
  call causes names it: `(via var.public, set in module.db in envs/prod/main.tf:3)`.

When a pull request changes only a `module` block, the module it calls is checked with the new
values even though its files did not change, and only what those values cause is reported.

Values from a file passed with `-var-file`, the command line, a `TF_VAR_` variable, a module
from a registry or a Git URL, or another resource's attribute are not known before plan. A
guard set from one of those is reported as `unresolved_value`, which never blocks. A value set
in a variable file or by a module call gets no one-click fix: replacing the reference with a
literal would cut the variable off from its other callers.

## Scans without network access

A paid plan normally downloads its extended packs over HTTPS during the scan. In an isolated
(air-gapped) environment, download each pack once as a signed file on a machine that has
access, copy it in, and pass it with `--pack-file`:

```sh
# On a connected machine, once a quarter. TFPDF_LICENSE_KEY is your API key.
curl -fsS -H "Authorization: Bearer $TFPDF_LICENSE_KEY" \
  -o tfpdf-aws.pack.json https://api.tfpredeployfirewall.com/v1/rulepacks/aws/signed

# In the isolated environment.
tf-predeploy-firewall --full-repo-scan --pack-file tfpdf-aws.pack.json
```

Repeat `--pack-file` for each provider (`aws`, `azurerm`, `google`, `google-beta`,
`kubernetes`, `helm`, `cloudflare`), or set
`TFPDF_PACK_FILES` to a comma-separated list.

With `--pack-file`, the scan makes no call to the hosted service. A license key is ignored
(with a warning), so there is no usage reporting, no waivers and no history, and `--autofix` is
refused.

Offline means no network at all: no pull request comment is posted with `--pack-file`. Write the report with `--format` or `--sarif-output` and
publish it from the pipeline.

Each file is signed with Ed25519 by the hosted service, and the scanner checks the signature
against the public keys built into it before using anything in the file. The signature covers
the pack, its provider, the organisation it was issued to and its expiry date. A file is valid
for 90 days. A file that is expired, modified, or signed by a key the scanner does not know is
named on stderr and its provider falls back to the embedded pack: the scan still runs, and the
report lists the resources it could not check. Signed files come with paid plans, not the
trial.

The verification uses only the Python standard library, so installing the scanner offline
still needs nothing beyond PyYAML.

## Local configuration

The default path is `config/default.yml`, relative to the invocation directory.
Override it with `--config` or `SCANNER_CONFIG`. A missing file keeps the defaults;
a malformed file fails visibly.

A pull request is judged by the settings of the branch it targets. When it modifies the file
given by `--config` or `--rules`, the scan uses the version the branch started from and says so;
the new one applies once merged. Otherwise a pull request could silence the finding it adds. The
MCP server does the same in `branch` mode. This does not cover the baseline or inline ignore
comments, which a pull request can still change: review them like code. `--full-repo-scan`,
`--staged` and `--uncommitted` read the file on disk.

This repository's own config excludes intentionally
insecure test fixtures and is not a template you need to copy.

```yaml
block_threshold: high
suggestions: true
plan_blast_radius_threshold: 10
ignore_rules: []
ignore_paths:
  - path: "legacy/**"
    categories: [missing_lifecycle]
enforce_rules: []
```

`enforce_rules` contains **rule ids** of validated rules that may block. Naming an
experimental rule has no effect and prints a warning; to enforce one anyway, override
its `maturity` in a rule pack that extends the built-in rules (`--print-rules` shows
them).

`ignore_rules` contains **category names**, listed in the [rule reference](rules.md).
An `ignore_paths` entry without categories suppresses every category under that path.
`**` matches across directory levels. To suppress one location, add the category on
that line or immediately above it:

```hcl
# tf-firewall-ignore: missing_lifecycle
resource "aws_s3_bucket" "temporary" {
  bucket = "example-temporary-storage"
}
```

Environment overrides include `SCANNER_BLOCK_THRESHOLD`,
`SCANNER_PLAN_BLAST_RADIUS_THRESHOLD`, `SCANNER_SUGGESTIONS`, and
`SCANNER_CONTEXTUAL_SEVERITY`. To request extra
GitHub reviewers on critical findings, configure `require_second_reviewer_users` or
`require_second_reviewer_teams`; mandatory approval is a branch-protection setting.

## Contextual severity

A rule judges one setting; the configuration around it decides how much that setting
matters. The scanner moves a finding's severity in these cases, and appends the reason to
its message, such as `[severity high → critical: administration or database port open to the
internet: 22 (SSH)]`:

| Context | Effect |
|---|---|
| An open ingress rule (`0.0.0.0/0` or `::/0`) on every port, or on an administration or database port (22, 3389, 3306, 5432, 6379, 27017…) | critical |
| The same rule opening only port 80 or 443 | medium |
| The same rule allowing only ICMP | low |
| `missing_lifecycle` on a resource that sets `deletion_protection = true` (or `termination_protection`, `disable_api_termination`) | low |
| Any finding under a non-production path (`examples/`, `_example/`, `test/`, `tests/`, `fixtures/`, `samples/`, `demo/`, `sandbox/`…), or judged with a value an example or a test passes to a module, except keys in a recognized credential format, unreadable files and custom rules | low |
| A data-loss finding (`missing_lifecycle`, `skip_final_snapshot`, `s3_force_destroy`, `deletion_protection_disabled`, `destroy_deletes_contents`, a confirmed `force_new_change`) under `prod/`, `production/` or `prd/` | one level up |

Ports are read only when written as literals; a port from a variable leaves the severity as
the rule set it. Plan findings are not moved by path, because they name the plan file.

Change the directories, or turn the whole adjustment off, in the local config:

```yaml
contextual_severity: true        # false turns every adjustment off
nonproduction_paths: ["examples/**", "**/examples/**", "sandbox/**"]
production_paths: ["envs/prod/**", "live/production/**"]   # [] turns this one off
```

`SCANNER_CONTEXTUAL_SEVERITY=false` does the same as `contextual_severity: false`. Baselines
match without severity or message, so an accepted finding stays accepted when its severity
moves.

## Baselines

After reviewing existing findings, write and commit a baseline:

```sh
tf-predeploy-firewall --full-repo-scan --write-baseline .tf-firewall-baseline.json
```

Pass `--baseline .tf-firewall-baseline.json` to later scans, or set the Action's
`baseline` input. Matching uses rule name, category, resource, and file, not severity,
message, or line number. Review acceptances when the risk changes. Version 1 files
lack rule identity and match more broadly; regenerate them to use version 2.

## Custom rules

Simple organization-specific checks go in the local config:

```yaml
custom_rules:
  - id: no-iam-users
    resource_type: aws_iam_user
    severity: high
    message: "Use IAM roles instead of long-lived IAM users."
```

Preview them with `tf-predeploy-firewall --rules-dry-run`. This scans the whole
repository without posting comments or reporting usage. Matches do not fail the
command; invalid configuration still does. See [architecture](architecture.md) for
where custom rules enter the engine.

For a complete external rule pack, export `tf-predeploy-firewall --print-rules` to a
YAML file and load it with `--rules path/to/rules.yml`. It replaces built-ins unless
it declares `extends: builtin`. External packs are data, not executable Python.

## Pre-commit

Add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/foadtalsi/tf-predeploy-firewall
    rev: v1.9.1
    hooks:
      - id: tf-predeploy-firewall
```

The hook scans the Git index, including supported variable files. It can therefore
report different findings from a working-tree scan after selective staging.

## Optional plan input

Create a plan using your normal Terraform workflow, then export and scan it:

```sh
terraform show -json tfplan > plan.json
tf-predeploy-firewall --base-ref origin/main --plan-json plan.json
```

The scanner reads that file; it never runs Terraform itself. The plan adds confirmed
replacement, drift, and blast-radius checks. Plan files can contain sensitive values;
keep them within your normal plan-handling workflow.

## Hosted scan history

Set `TFPDF_LICENSE_KEY` to enable hosted reporting, waivers, and extended schema packs.
Repository identity resolves from `--repo-name` / `TFPDF_REPO_NAME`, CI variables,
then the Git remote. A missing identity produces a warning and skips reporting.

The reported scan initiator is the first nonempty value in `TFPDF_SCAN_ACTOR`,
`GITHUB_TRIGGERING_ACTOR`, `GITHUB_ACTOR`, or `GITLAB_USER_LOGIN`. Set
`TFPDF_SCAN_ACTOR` for local scans. This is reported metadata, not authenticated proof
of who authored the code. Paid dashboards can sort findings by date, user, and severity.

## Rules shared by an organization

On the Starter plan and above, an administrator can set in the dashboard what every repository
must respect: the severity findings block from, and the categories a repository cannot turn off.
With a license key, the scanner reads these rules at each scan and says what it applied.

They are a minimum. The configuration file, comments, baselines and rule packs of a repository can
make a scan stricter, never looser. An exception, set in the dashboard, lifts one rule for one
repository until a date. A dashboard waiver still accepts one precise finding.

When the service cannot be reached, the scanner uses the last rules it received, and says so. When
it never received any, it continues with the repository's own configuration, with a warning.

## What a provider upgrade breaks

On the Starter plan and above, `--provider-upgrade` compares the whole repository with another
version of a provider, before you change the version constraint:

```bash
tf-predeploy-firewall --provider-upgrade aws
```

```bash
tf-predeploy-firewall --provider-upgrade aws@6
```

The first line takes the latest version, the second the latest 6.x. In the GitHub Action, set the
`provider-upgrade` input. The report lists, with file and line:

- resource types, arguments and exported attributes that no longer exist;
- arguments that became required, and blocks that must now be written as arguments;
- arguments whose change now recreates the resource. An argument the older version leaves in doubt,
  because its provider decides in code, is not listed;
- version constraints that refuse the new version;
- files it could not read and modules kept outside the repository, which are not checked.

The version in use is read from `.terraform.lock.hcl`, then from the version constraints. The
service keeps the last release of these earlier major versions: AWS 4 and 5, Azure 3 and 4, Google
and google-beta 5 to 7, Kubernetes 2, Helm 2 and Cloudflare 4. When the one you use is not there,
the report says so and lists only what the new version refuses.

Resources, data sources and `provider` blocks are compared. A schema does not describe changed
defaults or behavior: read the provider's upgrade guide too.

The exit code is 0 when nothing breaks, 1 when something does, and 2 when the check could not run.
The result is sent to the dashboard: repository name, versions, file names, resource names, the
messages of the report, and the sources of external modules. The code itself is not sent.

## AI auto-fix: Starter and Scale

This feature requires a CLI or Action revision containing auto-fix support and the
hosted `/v1/autofix` endpoint. Older `@v1` releases may not include it.

```sh
export TFPDF_LICENSE_KEY="your-api-key"
tf-predeploy-firewall --uncommitted --autofix
```

The server checks for an active Starter or Scale subscription and counts one
request per file: 100 a month on Starter, unlimited on Scale. Past that limit, the server answers
429 and the scan continues without auto-fix. Enabling auto-fix sends affected
Terraform files and their unwaived findings to the hosted service for Bedrock processing.
There is one proposal per file. The CLI displays a diff and asks for confirmation;
without a terminal, it only previews. It does not stage or commit files, and it refuses
to overwrite source that changed after the proposal was prepared.

In the scanner's GitHub Action step:

```yaml
with:
  license-key: ${{ secrets.TFPDF_LICENSE_KEY }}
  autofix: "true"
```

Keep the checkout and permissions from the [README](../README.md). Review the proposed
code, then accept it through **Commit suggestion**. Suggestions outside the PR diff
remain in the summary for manual application. Fork PRs without the license secret
continue scanning without Bedrock fixes.

Failed, empty, malformed, or truncated responses leave files and verdicts unchanged;
existing deterministic suggestions remain available. The service limits requests to
64 KiB and generation to 2,048 tokens. After accepting a fix, review it, validate the
Terraform, and rerun the scan. Acceptance does not change the current scan's verdict.

### Keeping the code in the EU

By default the hosted service runs the model in the United States. With
`--autofix-region eu` (Action input `autofix-region: "eu"`, or `TFPDF_AUTOFIX_REGION=eu`),
it runs the same model through Bedrock's EU inference profile, which processes the request
only in EU regions. The corrections are the same; the monthly allowance is shared between
the two regions.

### Using your own model

With `--autofix-endpoint`, the scanner asks your own model for corrections instead of the
hosted service. Any server that speaks the OpenAI chat completions API works: vLLM, Ollama,
Azure OpenAI, Mistral's API, and others. Give the base URL, before `/chat/completions`:

```sh
export TFPDF_LICENSE_KEY="your-api-key"
export TFPDF_AUTOFIX_ENDPOINT_KEY="token-for-your-endpoint"   # if it needs one
tf-predeploy-firewall --uncommitted --autofix \
  --autofix-endpoint https://llm.internal/v1 --autofix-model qwen2.5-coder-32b
```

In the Action, set `autofix-endpoint`, `autofix-model` and, from a secret,
`autofix-endpoint-key`.

The Terraform files and findings then go only to your endpoint. The hosted service receives
one request per scan, carrying nothing but the license key, to check that the plan includes
auto-fix; those checks do not count against the monthly allowance. The scanner warns when the
endpoint is not HTTPS. A single Markdown fence around the answer is removed; anything else that
is not Terraform which parses is discarded, exactly as with the hosted service. The quality of
the corrections is the quality of your model.

## Verify a release

Each release after v1.3.1 is built once from its tag by
[the release workflow](../.github/workflows/release.yml), and every published file can be
traced back to that build:

- The wheel and sdist on the GitHub release carry a build provenance attestation, signed
  through GitHub's OIDC identity and recorded in a public transparency log.
- `checksums.txt` lists their SHA-256 digests, and a CycloneDX SBOM
  (`tf-predeploy-firewall-<tag>.cdx.json`) lists the package and the dependencies it
  installed with.
- The Action image is also published as `ghcr.io/foadtalsi/tf-predeploy-firewall:<tag>`,
  with its own attestation and SBOM.

Verify a downloaded package, or the image, with the GitHub CLI:

```sh
gh attestation verify tf_predeploy_firewall-<version>-py3-none-any.whl \
  --repo foadtalsi/tf-predeploy-firewall
gh attestation verify oci://ghcr.io/foadtalsi/tf-predeploy-firewall:<tag> \
  --repo foadtalsi/tf-predeploy-firewall
```

The Action itself still builds its image from the `Dockerfile` at the tag you reference.
The base image is pinned by digest and every Python package by version and hash
(`requirements/`); only `git` and `ca-certificates` come from the Debian archive at build
time. Pin the Action to a release commit SHA rather than `@v1` if your policy requires
immutable references; the release page names the commit.
