# TF Pre-Deploy Firewall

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

[Usage](docs/usage.md) · [Rules](docs/rules.md) · [Coding agents](docs/coding-agents.md) · [Architecture](docs/architecture.md) ·
[Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## Run your first scan

Requires Python 3.11 or later and Git. Install from this repository:

```sh
pipx install "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1"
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

See [Checking Terraform written by coding agents](docs/coding-agents.md) for Codex, OpenCode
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

A real run on the [demo configuration](https://github.com/foadtalsi/tf-predeploy-firewall/tree/main/demo)
(`--format text`; in a pull request the same findings become one summary comment plus inline
suggestions):

```text
42 finding(s) — 4 critical, 19 high, 12 medium, 7 low  ✗ blocked at high

critical  hardcoded_credential
  "password" resolves to a hardcoded string literal, not a secret reference — credentials must
  not be committed in plain text
  credentials.tf:16  aws_db_instance.billing_primary

high  public_data_store
  aws_db_instance.analytics sets publicly_accessible = true — this attaches a public IP and puts
  the data store on the internet, where only its security group stands between it and the world
  insecure.tf:11  aws_db_instance.analytics
```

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
[benchmark](docs/benchmark.md). Use a broad scanner for breadth and this one to review what a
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
see [Verify a release](docs/usage.md#verify-a-release). The action creates or updates
a summary comment and posts exact fixes as review suggestions. Review a suggestion
before accepting it with **Commit suggestion**. Repository branch protection controls
whether a failed scan prevents merging.

These docs describe the current source. Installation examples use `@v1`; newer
features such as AI auto-fix require a release or commit containing them.
See [the Action inputs](action.yml) and [usage guide](docs/usage.md).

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

The [rule reference](docs/rules.md) explains each category and suggested remediation.
Severity is ordered **low → medium → high → critical**. By default, an unaccepted
finding at **high** or **critical** makes the scan fail. Severity follows context: an
internet-facing SSH or database port is critical while a public port 443 is medium, and
findings under `examples/` or `test/` drop to low except credentials. Each moved finding says
why; see [contextual severity](docs/usage.md#contextual-severity).

Static analysis has limits. Unresolved expressions are not guessed. Schema checks
cover the resource types in the loaded packs: the scanner embeds packs for AWS, Azure
(`azurerm`), Google Cloud (`google`), Kubernetes (`kubernetes`), Helm (`helm`) and Cloudflare
(`cloudflare`), each describing a **subset** of the provider's resource types (40 to 53 per
provider, and Helm's single `helm_release`; the scan's first log line prints the exact count).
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
[usage guide](docs/usage.md).

## What is free and what needs a key

| Capability | Without a license key | With a license key |
|---|---|---|
| Parser, built-in rules, reports, baselines, custom rules, plan checks | Yes | Yes |
| Embedded schema packs (subset of AWS, Azure, Google Cloud, Kubernetes, Helm, Cloudflare types) | Yes | Yes |
| Full provider schemas, `google-beta` pack | No | Yes |
| Signed packs for scans without network access (`--pack-file`) | No | Yes |
| Scan history, dashboard waivers | No | Yes |
| [Rules shared by an organization's repositories](docs/usage.md#rules-shared-by-an-organization) | No | Starter, Growth and Scale plans |
| [What a provider upgrade breaks](docs/usage.md#what-a-provider-upgrade-breaks) (`--provider-upgrade`) | No | Starter, Growth and Scale plans |
| AI auto-fix (hosted in the US or the EU, or your own model) | No | Starter, Growth and Scale plans |
| AWS read-only severity adjustment | Yes (optional extra) | Yes |

When a changed resource has a type outside the embedded packs, the report says how many
resources were not checked for unknown arguments or ForceNew changes, and which types.

## Optional integrations

The local scanner works independently of the hosted service. A license key enables
extended provider coverage, scan history, and dashboard waivers. AI-generated
fixes require explicit opt-in and an active **Starter**, **Growth**, or **Scale** plan; users
accept the proposed code in the CLI or GitHub. The scanner never touches your cloud accounts.
The cloud backend is a separate project.

## Read and contribute to the code

Start with the [architecture guide](docs/architecture.md) to follow a scan from Git
changes to findings. [CONTRIBUTING.md](CONTRIBUTING.md) covers local setup, tests, rule
changes, and generated documentation.

## License

[MIT](LICENSE).

<!-- mcp-name: io.github.foadtalsi/tf-predeploy-firewall -->
