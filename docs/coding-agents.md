# Checking Terraform written by coding agents

A coding agent that edits Terraform can produce a change that looks right and destroys a
database on apply: a renamed identifier, a changed engine, a `prevent_destroy` that was never
there. The scanner ships an MCP server, `tf-predeploy-firewall-mcp`, so the agent can check its
own change and fix it before it opens the pull request, instead of a reviewer catching it later.

## What the server offers

One tool, `scan_terraform`. It runs the same checks as the CLI, in one of two ways:

| Arguments | What is scanned |
|---|---|
| `repo_dir` (and `mode`) | A git repository on disk. `mode` is `uncommitted` (default: the working-tree changes against `HEAD`, the change the agent is about to propose), `staged`, or `full` (every `.tf` file). The repository's `config/default.yml` applies when present. |
| `files` (and `base_files`) | File contents passed in the call, as `{path, content}` objects. With `base_files`, the same paths before the change, ForceNew replacements are detected exactly as on a pull request. |

The result lists each finding with its severity, rule, file, line, resource, message and, when
one is safe, a suggested fix. It also says whether the change would be blocked at the block
threshold, and which resources could not be checked against a provider schema.

The server reads nothing but what it is given, writes nothing to the repository, and posts no
comment. It uses only the Python standard library.

## Install

```sh
pipx install "git+https://github.com/foadtalsi/tf-predeploy-firewall@v1"
```

This installs `tf-predeploy-firewall` and `tf-predeploy-firewall-mcp`. Without a license key
the scan uses the embedded packs. With `TFPDF_LICENSE_KEY` set in the server's environment it
loads the full provider schemas, as the CLI does; with `TFPDF_PACK_FILES` it reads signed packs
and makes no network call.

## Claude Code

Add the server to the project, so everyone working on the repository gets it:

```sh
claude mcp add --scope project tf-predeploy-firewall -- tf-predeploy-firewall-mcp
```

This writes `.mcp.json` at the repository root. To pass a license key without committing it,
reference an environment variable:

```json
{
  "mcpServers": {
    "tf-predeploy-firewall": {
      "command": "tf-predeploy-firewall-mcp",
      "env": { "TFPDF_LICENSE_KEY": "${TFPDF_LICENSE_KEY}" }
    }
  }
}
```

Then tell the agent when to use it, in `CLAUDE.md`:

```markdown
## Terraform
Before proposing any change to `.tf` files, call the `scan_terraform` tool with `repo_dir` set
to this repository. Fix every finding at or above the block threshold, or explain in the pull
request why it is intended. Never remove a `prevent_destroy` to make a finding go away.
```

## OpenAI Codex

Add the server with one command; it is written to `~/.codex/config.toml`, which the Codex CLI,
desktop app and IDE extension share:

```sh
codex mcp add tf-predeploy-firewall --env TFPDF_LICENSE_KEY=your-api-key -- tf-predeploy-firewall-mcp
```

Leave out `--env` to scan with the embedded packs. The resulting entry, if you prefer to write
it yourself:

```toml
[mcp_servers.tf-predeploy-firewall]
command = "tf-predeploy-firewall-mcp"
env = { TFPDF_LICENSE_KEY = "your-api-key" }
```

and the instruction to the repository's `AGENTS.md`:

```markdown
## Terraform
Before proposing any change to `.tf` files, call the `scan_terraform` tool with `repo_dir` set
to this repository, and fix every finding at or above the block threshold.
```

## OpenCode

Add the server to the project's configuration (add `--global` for every project):

```sh
opencode mcp add tf-predeploy-firewall -- tf-predeploy-firewall-mcp
```

The resulting entry in `opencode.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "tf-predeploy-firewall": {
        "type": "local",
        "command": ["tf-predeploy-firewall-mcp"]
      }
    }
  }
}
```

OpenCode reads the same `AGENTS.md` instruction as Codex. To use a license key, pass
`TFPDF_LICENSE_KEY` to the server as OpenCode's MCP documentation describes for environment
variables.

Configuration formats of these agents change between versions; if a key above is not
recognised, check the agent's own MCP documentation. The server side does not change: it is a
command that speaks MCP on stdio.

## Without an agent that speaks MCP

The CLI gives the same answer to anything that can run a command:

```sh
tf-predeploy-firewall --uncommitted --format markdown
```

It exits 1 when a finding reaches the block threshold, 0 otherwise.

## Keep the pull request check

An agent can ignore an instruction. The scan in the pull request, with the GitHub Action or
the CLI in CI, is what blocks the merge; the MCP server is there so the agent gets the same
answer earlier and the pull request arrives clean.
