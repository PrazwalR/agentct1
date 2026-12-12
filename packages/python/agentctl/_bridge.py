"""Bridge to the TypeScript agentctl engine via the `agentctl eval` JSON command.

Keeps a single decision engine (the TS core) instead of reimplementing policy,
behavioral, and intent logic in Python. Requires Node.js and the built CLI.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path


def _node_bin() -> str:
    return os.environ.get("NODE_BIN") or shutil.which("node") or "node"


def _cli_path() -> str:
    """Locate packages/cli/dist/cli.js (override with AGENTCTL_CLI)."""
    override = os.environ.get("AGENTCTL_CLI")
    if override:
        return override
    here = Path(__file__).resolve()
    # packages/python/agentctl/_bridge.py -> repo root is parents[3]
    return str(here.parents[3] / "packages" / "cli" / "dist" / "cli.js")


def call_bridge(message: dict) -> dict:
    """Send one message to the TS engine and return its JSON reply."""
    payload = json.dumps(message)
    proc = subprocess.run(
        [_node_bin(), _cli_path(), "eval"],
        input=payload,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"agentctl eval failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout.strip())


async def call_bridge_async(message: dict) -> dict:
    """Async variant.

    The bridge shells out to Node, which takes tens of milliseconds. Doing that with
    blocking `subprocess.run` inside an async agent stalls the whole event loop, so
    the async path gets a real async subprocess rather than a sync call in a wrapper.
    """
    payload = json.dumps(message)
    proc = await asyncio.create_subprocess_exec(
        _node_bin(),
        _cli_path(),
        "eval",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate(payload.encode())
    if proc.returncode != 0:
        raise RuntimeError(f"agentctl eval failed: {stderr.decode().strip()}")
    return json.loads(stdout.decode().strip())
