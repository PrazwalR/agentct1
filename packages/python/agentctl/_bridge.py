"""Bridge to the TypeScript agentctl engine via the `agentctl eval` JSON command.

Keeps a single decision engine (the TS core) instead of reimplementing policy,
behavioral, and intent logic in Python. Requires Node.js and the agentctl CLI.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import List

log = logging.getLogger(__name__)

#: The engine gives up on a locked database or a slow model well before this.
TIMEOUT_SECONDS = 90


class PaymentDecisionError(RuntimeError):
    """The guard could not reach a decision, so the payment is refused."""


class EngineTimeout(PaymentDecisionError):
    """The engine was stopped before it answered. What it had done by then is unknown."""


def _command() -> List[str]:
    """How to start the engine: $AGENTCTL_CLI, else this repository's build, else PATH."""
    # packages/python/agentctl/_bridge.py -> packages/cli/dist/cli.js
    built = Path(__file__).resolve().parents[2] / "cli" / "dist" / "cli.js"
    cli = (
        os.environ.get("AGENTCTL_CLI")
        or (str(built) if built.exists() else None)
        or shutil.which("agentctl")
    )
    if not cli:
        raise PaymentDecisionError(
            "the agentctl CLI was not found: build it (`pnpm -r build`), put `agentctl` on "
            "PATH, or set AGENTCTL_CLI to its cli.js"
        )
    if not cli.endswith(".js"):
        return [cli, "eval"]
    node = os.environ.get("NODE_BIN") or shutil.which("node")
    if not node:
        raise PaymentDecisionError("Node.js was not found: install it or set NODE_BIN")
    return [node, cli, "eval"]


def _reply(returncode: int | None, stdout: bytes, stderr: bytes) -> dict:
    problems = stderr.decode(errors="replace").strip()
    if returncode != 0:
        raise PaymentDecisionError(f"agentctl eval failed: {problems}")
    for line in problems.splitlines():  # warnings, for example about an altered log
        log.warning("%s", line)
    return json.loads(stdout)


def call_bridge(message: dict) -> dict:
    """Send one message to the TS engine and return its JSON reply."""
    try:
        proc = subprocess.run(
            _command(),
            input=json.dumps(message).encode(),
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise EngineTimeout(f"agentctl eval took over {TIMEOUT_SECONDS} s") from None
    return _reply(proc.returncode, proc.stdout, proc.stderr)


async def call_bridge_async(message: dict) -> dict:
    """Async variant, so that waiting for the engine does not stall the event loop.

    If the caller is cancelled the engine is stopped before the cancellation continues.
    """
    proc = await asyncio.create_subprocess_exec(
        *_command(),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(json.dumps(message).encode()), TIMEOUT_SECONDS
        )
    except asyncio.TimeoutError:
        raise EngineTimeout(f"agentctl eval took over {TIMEOUT_SECONDS} s") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return _reply(proc.returncode, stdout, stderr)
