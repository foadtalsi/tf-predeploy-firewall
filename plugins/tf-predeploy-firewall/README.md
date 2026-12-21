# tf-predeploy-firewall

Claude writes Terraform that looks right and still deletes a database, invents an argument or
opens a port to the internet. This plugin makes Claude check every Terraform change it writes and
fix what is wrong before you see the pull request.

It finds, among 152 rules for AWS, Azure, Google Cloud, Kubernetes, Helm and Cloudflare:

- changes that destroy and recreate a stateful resource, and missing `prevent_destroy`;
- resource types, arguments and values that do not exist;
- hardcoded secrets, public access and missing encryption;
- settings the cloud provider rejects at deploy time.

It needs no Terraform, no `terraform init` and no cloud credentials.

## What it adds to Claude Code

- **An MCP server** with two read-only tools. `scan_terraform` checks everything the branch
  changes against its base, committed or not. `explain_rule` says what a rule looks for and how
  to satisfy it.
- **A hook** that runs after Claude edits a file. When the file is Terraform, it scans the branch
  and tells Claude what would block. It does nothing for other files.
- **A skill** that tells Claude when to scan, how to apply a fix, and never to silence a rule to
  get around it.

## Try it

In a Git repository that contains Terraform, ask Claude:

1. "Add an RDS PostgreSQL database for the orders service, then check it with
   tf-predeploy-firewall."
2. "Scan the Terraform on this branch and fix everything that would block the merge."
3. "Check all the existing Terraform in this repository and list the most serious problems."
4. "Explain the rule rds_storage_not_encrypted and how to satisfy it."

## Requirements

- Python 3.11 or later, available as `python3`. On macOS, the `python3` that ships with Apple's
  developer tools is older: install a current one from python.org or with Homebrew.
- Git.

Claude Code runs the whole plugin. In Cowork, the server and the hook run only in a session on
your own computer. In Claude chat, only the skill loads, and it has no scanner to call.

## What it runs, reads and sends

- It runs the Python source in this folder and `git`, to read what the branch changes. It
  installs and downloads no package. The scanner is in `lib/tfpdf`, copied unchanged from the
  repository, and `lib/yaml` is the source of PyYAML 6.0.3 (MIT license).
- It reads the Terraform files of the repository Claude works in, and the scanner's own
  configuration there. It never changes the repository. A scan can write temporary files, which
  it deletes.
- **Without an API key, which is the default, it sends nothing anywhere.** There is no telemetry.
- With the optional API key of a paid plan, entered in the plugin's settings, it calls
  `https://api.tfpredeployfirewall.com` with the key to download provider schemas (it sends the
  provider's name, such as `aws`) and your organization's waivers (it sends the repository's name,
  such as `acme/infra`). The schemas are cached in your user cache folder. It never sends your
  Terraform code or the findings.

Privacy notice: https://tfpredeployfirewall.com/legal.html#privacy

## Troubleshooting

- **The server does not connect.** Run `python3 --version`: it must be 3.11 or later.
- **"no Terraform file differs in this comparison".** The branch has no Terraform change. Ask
  Claude to scan with mode `full` to check existing code.
- **A finding looks wrong.** Ask Claude to explain the rule, then report it at
  https://github.com/foadtalsi/tf-predeploy-firewall/issues.

Support: sales@tfpredeployfirewall.com. License: MIT.
