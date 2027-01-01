"""Claude Code PreToolUse hook. Reads JSON on stdin, fails closed."""
from __future__ import annotations

import json
import os
import sys

from . import config, guard


def handle(event: dict) -> dict | None:
    tool = event.get("tool_name")
    data = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    root = os.environ.get("CLAUDE_PROJECT_DIR") or config.find_root(cwd)
    if tool == "Bash":
        cfg = config.load(root)
        decision = guard.guard_command(cfg, data["command"], cwd, source="hook")
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        cfg = config.load(root)
        decision = guard.guard_write(cfg, data.get("file_path") or data["notebook_path"], cwd)
    elif tool == "Read":
        cfg = config.load(root)
        decision = guard.guard_read(cfg, data["file_path"], cwd)
    else:
        return None
    # "pass" returns nothing on purpose: canundo only ever makes things stricter.
    if decision.action == "pass":
        return None
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision.action,
        "permissionDecisionReason": decision.message,
    }}


def run(stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    try:
        output = handle(json.load(stdin))
    except BaseException as exc:  # exit 2 blocks the tool call: never fail open
        print(f"canundo could not check this action, so it was blocked: {exc}", file=sys.stderr)
        return 2
    if output:
        json.dump(output, stdout)
    return 0
