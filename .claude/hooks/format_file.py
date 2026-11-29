import json
import subprocess
import sys
from pathlib import Path

hook_event = json.load(sys.stdin)
file = hook_event.get("tool_input", {}).get("file_path", "")
if file.endswith(".py") and Path(file).exists():
    subprocess.run(["uv", "run", "ruff", "format", "--", file], capture_output=True, check=False)
    subprocess.run(
        ["uv", "run", "ruff", "check", "--fix", "--", file], capture_output=True, check=False
    )
