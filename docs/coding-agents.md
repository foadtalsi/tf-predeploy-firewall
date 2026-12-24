# Checking Terraform written by coding agents

A coding agent that edits Terraform can produce a change that looks right and destroys a
database on apply: a renamed identifier, a changed engine, a `prevent_destroy` that was never
there. The scanner ships an MCP server, `tf-predeploy-firewall-mcp`, so the agent can check its
own change and fix it before it opens the pull request, instead of a reviewer catching it later.

## Claude Code: one command

```sh
claude plugin install tf-predeploy-firewall --marketplace foadtalsi/tf-predeploy-firewall
```

Run it in a terminal, then open a new Claude Code session; `claude plugin list` shows it as
enabled. Claude Code before 2.1.275 needs two commands instead: `claude plugin marketplace add
foadtalsi/tf-predeploy-firewall`, then `claude plugin install
tf-predeploy-firewall@tf-predeploy-firewall`. The plugin brings three things:

- the MCP server, whose source is in the plugin, so no package is installed or downloaded;
- a hook that scans the branch after every edit to a Terraform file and, when the change would
  be blocked, tells Claude what blocks, next to the edit's result. Claude does not have to
  remember to scan;
- a skill that tells Claude when to scan, how to apply the fixes, and never to silence a rule.

It needs Python 3.11 or later as `python3`. The one Apple ships with its developer tools is older;
`brew install python` installs a current one. To scan with your plan's full provider schemas and
your organization's waivers, enter your API key as the plugin's option: `/plugin configure
tf-predeploy-firewall@tf-predeploy-firewall`. The plugin does not read a `TFPDF_LICENSE_KEY` set
in your shell.

## What the server offers

Two tools, both read-only: they write nothing to the repository and post no comment.

### `scan_terraform`

| Arguments | What is scanned |
|---|---|
| `repo_dir` | A git repository on disk, by absolute path (a directory inside it works too). |
| `mode` | `branch` (default): everything the branch changes against its base, committed or not, which is what the pull request will contain. `uncommitted`: working-tree changes against `HEAD` only. `staged`: what `git add` has staged. `full`: every Terraform file. |
| `base_ref` | With `branch`: the branch the pull request targets. By default the remote's default branch, then `origin/main`, `origin/master`, `main`, `master`. |
| `plan_json` | Absolute path to `terraform show -json <planfile>` output, for the checks only a plan can answer: confirmed replacements, drift, how many resources the apply destroys. |
| `files`, `base_files` | File contents passed in the call, as `{path, content}` objects, instead of `repo_dir`. With `base_files`, the same paths before the change, replacements are detected exactly as on a pull request. |

A repository scan uses what the CI check uses, resolved against the repository root: the
configuration at `SCANNER_CONFIG` (default `config/default.yml`), the baseline at
`TFPDF_BASELINE` when set, and, with a license key, the waivers granted in the dashboard. The
agent is blocked by exactly what would block the pull request. In `branch` mode, a configuration
the branch itself modifies is read as it was before the change, so an agent cannot loosen it.

The result says whether the change would be `blocked`, what was compared (`scanned`), how many
files were read (`files_scanned`) and lists the findings most severe first. Each finding has its
severity, rule, file, line, resource, message and `blocks`, whether it alone would block the
merge. When a safe fix exists, `fix` is an exact edit: replace lines `start_line` to `end_line`
of `file` with `replacement`. `files_scanned: 0` means nothing was checked, and the result says
so: it is not an all-clear.

### `explain_rule`

Pass a finding's `rule`. It returns what the rule checks, why it matters and how to satisfy it,
so the agent fixes the cause instead of working around the message.

## Install the server yourself

With [uv](https://docs.astral.sh/uv/), the server runs without a separate install step:

```sh
uvx --from "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1" tf-predeploy-firewall-mcp
```

Or install it once with pipx, which puts `tf-predeploy-firewall` and
`tf-predeploy-firewall-mcp` on the PATH:

```sh
pipx install "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1"
```

The commands below use `uvx`. With pipx, replace everything after `--` by
`tf-predeploy-firewall-mcp`.

### Claude Code, without the plugin

```sh
claude mcp add --scope project tf-predeploy-firewall -- uvx --from "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1" tf-predeploy-firewall-mcp
```

This writes `.mcp.json` at the repository root, so everyone working on the repository gets it.
The after-edit hook goes in `.claude/settings.json`:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit",
        "hooks": [
          { "type": "command", "command": "tf-predeploy-firewall hook", "timeout": 120 }
        ]
      }
    ]
  }
}
```

`tf-predeploy-firewall hook` reads the edit Claude Code passes on stdin, ignores anything that
is not Terraform, and answers only when the branch would be blocked.

### OpenAI Codex

```sh
codex mcp add tf-predeploy-firewall -- uvx --from "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1" tf-predeploy-firewall-mcp
```

The entry lands in `~/.codex/config.toml`, which the Codex CLI, desktop app and IDE extension
share. A key is optional: to use your plan's full provider schemas and waivers, add `--env
TFPDF_LICENSE_KEY=your-api-key` before `--`.

### OpenCode

```sh
opencode mcp add tf-predeploy-firewall -- uvx --from "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1" tf-predeploy-firewall-mcp
```

Add `--global` for every project. A key is optional: OpenCode passes its own environment to the
server, so export `TFPDF_LICENSE_KEY` in the shell that starts it.

### Tell the agent when to scan

The server sends the agent its instructions when it connects. Agents without the plugin's skill
follow them better with the same rule in `CLAUDE.md` or `AGENTS.md`:

```markdown
## Terraform
After every Terraform edit, and before committing or opening a pull request, call
`scan_terraform` with `repo_dir` set to this repository. Fix every finding whose `blocks` is
true, applying its `fix` when it has one, and scan again until `blocked` is false. Never
silence a rule, edit the baseline or rename a resource to get around a finding.
```

Configuration formats of these agents change between versions; if a key above is not
recognised, check the agent's own MCP documentation. The server side does not change: it is a
command that speaks MCP on stdio.

## Without an agent that speaks MCP

The CLI gives the same answer to anything that can run a command:

```sh
tf-predeploy-firewall --base-ref main --format markdown
```

It exits 1 when a finding reaches the block threshold, 0 otherwise.

## Keep the pull request check

An agent can ignore an instruction. The scan in the pull request, with the GitHub Action or
the CLI in CI, is what blocks the merge; the MCP server is there so the agent gets the same
answer earlier and the pull request arrives clean.
