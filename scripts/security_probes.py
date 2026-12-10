#!/usr/bin/env python3
"""Fail-closed source probes. These are indicators, not exploit proofs."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
session = (root / "vfs/src/session.rs").read_text(encoding="utf-8")
mcp = (root / "vfs/src/mcp.rs").read_text(encoding="utf-8")
checks = {
    "legacy bearer token uses shared validator":
        "token.map(validate_bearer_token).transpose()" in session,
    "stdio child starts from cleared environment":
        "cmd.env_clear()" in mcp,
    "stdio child receives only explicit operational variables":
        all(f'"{name}"' in mcp for name in ("PATH", "HOME", "TMPDIR", "TEMP", "TMP")),
    "tools/list_changed is handled":
        "async fn on_tool_list_changed" in mcp,
}
failed = False
for name, passed in checks.items():
    print(f'{"PASS" if passed else "FAIL"}: {name}')
    failed |= not passed
sys.exit(1 if failed else 0)
