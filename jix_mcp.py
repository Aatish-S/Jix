"""Start the Jix MCP server from anywhere:  python jix_mcp.py --workspace DIR [--program FILE] [--attach HOST:PORT] [--edits none|safe|all]

For MCP clients that launch a command without letting you set its working directory. See docs/mcp.md.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bridge.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
