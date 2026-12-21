"""After an edit to a Terraform file, scan the branch and tell Claude what would block.

Claude Code passes the edit as JSON on standard input. An edit to any other file ends at once.
"""

import os
import sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036 - the user's python3 can be older
    # The edit itself is fine: the MCP server reports the missing Python version instead.
    sys.exit(0)

# Claude Code gives a hook the plugin's options under this name. Only the key entered in the
# plugin's settings is used, never one already set in the user's shell.
os.environ["TFPDF_LICENSE_KEY"] = os.environ.get("CLAUDE_PLUGIN_OPTION_LICENSE_KEY", "")

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))

from tfpdf.agenthook import run

sys.exit(run())
