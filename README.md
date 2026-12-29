# TF Pre-Deploy Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-foadtalsi-tf-predeploy-firewall-149ff92d/badge.svg)](https://www.tensorblock.co/mcp/servers/github-foadtalsi-tf-predeploy-firewall-149ff92d)

tfpredeployfirewall.com

An open-source scanner that reviews Terraform changes before deployment. It detects
unknown provider arguments, replacement risks, hardcoded credentials, and unsafe
configuration, then reports the affected files and lines. An argument the provider does
not declare is the usual signature of generated Terraform, which is why it is a first-class
check here, but the scanner reviews hand-written changes the same way.

The core is **MIT-licensed** and runs locally without an account, Terraform, cloud
credentials, or a plan. It includes its parser, rules, provider schema packs, and
report renderers. GitHub comments, AWS lookups, and hosted features use network
access when enabled.

[Usage](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md) · [Rules](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/rules.md) · [Coding agents](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/coding-agents.md) · [Architecture](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/architecture.md) ·
[Contributing](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/CONTRIBUTING.md) · [Roadmap](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/ROADMAP.md) · [Security](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/SECURITY.md) · [Changelog](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/CHANGELOG.md)

## Run your first scan

Requires Python 3.11 or later and Git. Install from [PyPI](https://pypi.org/project/tf-predeploy-firewall/):

```sh
pipx install tf-predeploy-firewall
cd /path/to/your/terraform-repository
tf-predeploy-firewall --full-repo-scan
```

No pipx yet? `brew install pipx` on macOS, `sudo apt install pipx` on Debian or Ubuntu, or
`py -m pip install --user pipx` on Windows, then `pipx ensurepath` and open a new terminal.

Pick what to scan, from inside your Terraform repository:

| Command | What it scans |
|---|---|
| `tf-predeploy-firewall --uncommitted` | What you have changed and not committed yet, new files included. The one to run while you work. |
| `tf-predeploy-firewall --staged` | Only what `git add` has staged. Put it in a pre-commit hook, so a secret is caught before it enters the history. |
| `tf-predeploy-firewall --base-ref main` | Everything your branch changes compared to `main`: what the pull request check will say. |
| `tf-predeploy-firewall --full-repo-scan` | Every `.tf` file, not only a change. For a first look at an existing repository, or a weekly audit. |

The exit code is 1 when a finding reaches your blocking threshold, so the same line blocks a CI
job. Add `--plan-json plan.json` (from `terraform show -json`) for three more checks,
`--format json` for machine-readable output, and `--help` for every option.

Coding agents (Claude Code, Codex, OpenCode and others) can check their own Terraform before
opening a pull request through the bundled MCP server, `tf-predeploy-firewall-mcp`. In Claude
Code, one command adds the server, a hook that scans after every Terraform edit, and a skill:

```sh
claude plugin install tf-predeploy-firewall --marketplace foadtalsi/tf-predeploy-firewall
```

See [Checking Terraform written by coding agents](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/coding-agents.md) for Codex, OpenCode
and older Claude Code versions.

[![TF Pre-Deploy Firewall MCP server](https://glama.ai/mcp/servers/foadtalsi/tf-predeploy-firewall/badges/score.svg)](https://glama.ai/mcp/servers/foadtalsi/tf-predeploy-firewall)

A full scan checks existing files. To review a change instead:

```sh
# Compare two commits or branches. Fetch the base branch first.
tf-predeploy-firewall --base-ref origin/main --head-ref HEAD

# Review local edits, including untracked files.
tf-predeploy-firewall --uncommitted

# Review exactly what is staged for the next commit.
tf-predeploy-firewall --staged
```

The scanner also checks `terragrunt.hcl`, `.tfvars`, `.tfvars.json`, and `.tfbackend` files.
Use `--help` for all options and `--format text` for a compact report in CI logs.

## What a finding looks like

Try it on the [demo configuration](https://github.com/foadtalsi/tf-predeploy-firewall/tree/main/demo),
a small file with the mistakes the scanner looks for:

```sh
git clone https://github.com/foadtalsi/tf-predeploy-firewall
tf-predeploy-firewall --repo-dir tf-predeploy-firewall/demo --full-repo-scan
```

It finds six problems that block, three warnings and ten recommended settings. Three of them:

```text
critical  Tutorial-copy pattern · hardcoded_credential
  "password" resolves to a hardcoded string literal, not a secret reference — credentials must not
  be committed in plain text
  main.tf:26  aws_db_instance.billing

high  Unknown/hallucinated attribute
  attribute "enable_deletion_protection" is not a known argument of aws_db_instance — likely
  hallucinated or deprecated; verify against the provider docs
  main.tf:33  aws_db_instance.billing

high  Tutorial-copy pattern · unsafe_zero_index_on_conditional
  output.logs_bucket reads aws_s3_bucket.logs[0], which does not exist when its count is 0, and
  nothing here checks it first — the plan then fails
  main.tf:65  output.logs_bucket
```

A report with more than ten problems names the ten to fix first: at the end in a terminal, at the
top in a pull request. There the findings are one summary comment, plus inline suggestions.

## How it differs from other scanners

Broad policy scanners such as Trivy (which absorbed tfsec) and Checkov ship large rule
libraries and scan the files as they are. This scanner is narrower and works on the
**change**:

- it compares the base and head revisions, so a changed `ForceNew` attribute on an existing
  resource is reported as a replacement risk;
- it checks arguments against the provider schema without running `terraform validate`;
- with `--plan-json` it adds confirmed replacement, drift and blast-radius checks;
- it needs no Terraform binary, plan or cloud credentials for the default checks.

Its built-in policy library is deliberately small and each rule is scored in the
[benchmark](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/benchmark.md). Use a broad scanner for breadth and this one to review what a
pull request changes; they do not replace each other.

## GitHub Actions

Save this as `.github/workflows/terraform-review.yml`:

```yaml
name: Terraform review
on:
  pull_request:
    paths:
      - "**/*.tf"
      - "**/*.tf.json"
      - "**/*.tofu"
      - "**/*.tofu.json"
      - "**/*.tfvars"
      - "**/*.tfvars.json"
      - "**/*.tfbackend"
      - "**/terragrunt.hcl"

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: foadtalsi/tf-predeploy-firewall@v1
```

The full checkout makes the base revision available. Pin each action to a full commit SHA
if your policy requires immutable references, `foadtalsi/tf-predeploy-firewall` included;
see [Verify a release](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md#verify-a-release). The action creates or updates
a summary comment and posts exact fixes as review suggestions. Review a suggestion
before accepting it with **Commit suggestion**. Repository branch protection controls
whether a failed scan prevents merging.

These docs describe the current source. Installation examples use `@v1`; newer
features such as AI auto-fix require a release or commit containing them.
See [the Action inputs](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/action.yml) and [usage guide](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md).

## What it checks

| Check | Example |
|---|---|
| Unknown arguments | An attribute absent from the loaded provider schema |
| Replacement risks | A changed `ForceNew` attribute on an existing resource |
| Credentials | Hardcoded passwords, known token formats, high-entropy secrets |
| Destruction guards | Missing `prevent_destroy`, `force_destroy = true`, `deletion_protection = false` |
| Version constraints | Unpinned modules or providers |
| Unsafe configuration | Public access, disabled encryption, broad IAM permissions |
| Optional plan checks | Confirmed replacement, unexplained drift, large blast radius |

The [rule reference](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/rules.md) explains each category and suggested remediation.
Severity is ordered **low → medium → high → critical**. By default, an unaccepted
finding at **high** or **critical** makes the scan fail. Severity follows context: an
internet-facing SSH or database port is critical while a public port 443 is medium, and
findings under `examples/` or `test/` drop to low except credentials. Each moved finding says
why; see [contextual severity](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md#contextual-severity).

Static analysis has limits. Unresolved expressions are not guessed. Schema checks
cover the resource types in the loaded packs: the scanner embeds packs for AWS, Azure
(`azurerm`), Google Cloud (`google`), Kubernetes (`kubernetes`), Helm (`helm`) and Cloudflare
(`cloudflare`), each describing a **subset** of the provider's resource types (43 to 53 per
provider, and Helm's single `helm_release`), and for the small providers `archive`, `azuread`,
`cloudinit`, `local`, `null`, `random`, `time` and `tls`. The scan's first log line prints the
exact count.
Nested arguments are checked at every depth: deep in a Kubernetes pod template, and inside
object values such as Cloudflare's `rules = [{ ... }]`, where Terraform itself may drop an
unknown key without an error.
For any other type, the unknown-argument and ForceNew checks do not run, and the scan says
so in a note that names the types, so silence is never a clean result. Credential, open-CIDR
and custom rules still apply to every resource. A resource with `provider = google-beta` is
not judged against the `google` schema, because google-beta accepts arguments the GA
provider does not have: its unknown-argument and ForceNew checks need the google-beta
pack, which a license key fetches. If a module's provider constraint
excludes the loaded schema version, the scanner warns and skips unknown-attribute
and ForceNew findings for that provider; other checks still run. It does not fetch
an older matching schema or replace `terraform validate` and plan review.

## Adopt it on an existing repository

Review the initial findings, then record accepted existing risks:

```sh
tf-predeploy-firewall --full-repo-scan --write-baseline .tf-firewall-baseline.json
tf-predeploy-firewall --full-repo-scan --baseline .tf-firewall-baseline.json
```

Commit the baseline and pass it in subsequent scans. Accepted findings remain
visible without blocking; new findings still count. Entries match rule, category,
resource, and file, so moving a line does not invalidate them.

For narrower exclusions, configuration, reports, and pre-commit setup, read the
[usage guide](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md).

## What is free and what needs a key

| Capability | Without a license key | With a license key |
|---|---|---|
| Parser, built-in rules, reports, baselines, custom rules, plan checks | Yes | Yes |
| Embedded schema packs (subset of AWS, Azure, Google Cloud, Kubernetes, Helm, Cloudflare types) | Yes | Yes |
| Full provider schemas, `google-beta` pack | No | Yes |
| Signed packs for scans without network access (`--pack-file`) | No | Yes |
| Scan history, dashboard waivers | No | Yes |
| [Rules shared by an organization's repositories](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md#rules-shared-by-an-organization) | No | Starter and Scale plans |
| [What a provider upgrade breaks](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/usage.md#what-a-provider-upgrade-breaks) (`--provider-upgrade`) | No | Starter and Scale plans |
| AI auto-fix (hosted in the US or the EU, or your own model) | No | Starter and Scale plans |
| AWS read-only severity adjustment | Yes (optional extra) | Yes |

When a changed resource has a type outside the embedded packs, the report says how many
resources were not checked for unknown arguments or ForceNew changes, and which types.

## Optional integrations

The local scanner works independently of the hosted service. A license key enables
extended provider coverage, scan history, and dashboard waivers. AI-generated
fixes require explicit opt-in and an active **Starter** or **Scale** plan; users
accept the proposed code in the CLI or GitHub. The scanner never touches your cloud accounts.
The cloud backend is a separate project.

## Read and contribute to the code

Start with the [architecture guide](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/docs/architecture.md) to follow a scan from Git
changes to findings. [CONTRIBUTING.md](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/CONTRIBUTING.md) covers local setup, tests, rule
changes, and generated documentation.

## License

[MIT](https://github.com/foadtalsi/tf-predeploy-firewall/blob/main/LICENSE).

<!-- mcp-name: io.github.foadtalsi/tf-predeploy-firewall -->
