---
name: terraform-firewall
description: Use whenever you write, change or review Terraform or OpenTofu (.tf, .tofu, .tfvars, terragrunt.hcl), and before you commit, push or open a pull request that touches Terraform. Checks the change with the tf-predeploy-firewall scanner and fixes what would block the merge.
---

# Checking Terraform before it reaches a pull request

The `tf-predeploy-firewall` MCP server checks Terraform for what a review misses: a change that
destroys and recreates a database on apply, a missing `prevent_destroy`, an argument or resource
type that does not exist, a hardcoded secret, a resource opened to the internet, a setting AWS
rejects at deploy time.

## When

- After you edit any Terraform file. The plugin's hook also scans after each edit and tells you
  when the branch would be blocked; scan yourself anyway before you finish.
- Before you commit, push or open a pull request that touches Terraform.

## How

1. Call `scan_terraform` with `repo_dir` set to the absolute path of the repository. The default
   mode, `branch`, checks everything the branch changes against its base, committed or not, with
   the repository's own configuration, baseline and waivers: what the pull request check will see.
2. Fix every finding whose `blocks` is `true`. When a finding has a `fix`, apply it exactly: it
   replaces lines `start_line` to `end_line` of `file` with `replacement`. Read its `note` first.
3. Call `explain_rule` with a finding's `rule` when the message alone does not tell you what to
   change.
4. Scan again until `blocked` is `false`. Findings that do not block are worth fixing when the
   fix is local and safe; mention the rest to the user.

If `files_scanned` is 0, nothing was checked: that is not an all-clear. Use `mode: "full"` to
check existing code.

## Never

- Never silence a rule, add it to an ignore list or edit the baseline to get a scan to pass.
- Never rename a resource to make a finding go away: renaming a stateful resource is itself what
  destroys it.
- If a finding looks wrong, say so to the user with the rule and the line, instead of working
  around it.
