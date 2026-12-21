"""Start the Terraform scanner's MCP server from the source in this plugin's lib folder."""

import sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036 - the user's python3 can be older
    sys.exit(
        "tf-predeploy-firewall needs Python 3.11 or later as python3; this is "
        + sys.version.split()[0]
    )

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))

from tfpdf.mcp import run

run()
