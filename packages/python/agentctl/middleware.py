"""LangChain-compatible payment-tool middleware.

Routes payment-tool calls through the agentctl guard before they execute. Kept
framework-light — it does not import LangChain, so it also works with CrewAI,
AutoGen, or any agent loop that offers a `wrap_tool_call` seam.

LangChain's middleware protocol is **async**: `wrap_tool_call` is awaited and so is
the handler it receives. This exposes `awrap_tool_call` for that, and keeps a
synchronous `wrap_tool_call` for plain agent loops. The async path uses a real async
subprocess so evaluating a payment never stalls the event loop.

Budget is reserved before the tool runs. If the tool returns, the payment is recorded
as settled; if it raises, as unknown, because it may have paid before failing. Both
count as spent.
"""

from __future__ import annotations

import inspect
import logging
from typing import Any, Awaitable, Callable, Iterable, Union

from .guard import FAILED, SETTLED, UNKNOWN, AgentGuard, PaymentDecisionError, PaymentRequest

log = logging.getLogger(__name__)

Handler = Callable[[str, dict], Union[Any, Awaitable[Any]]]


class AgentctlPaymentMiddleware:
    """Gate a named set of payment tools behind the guard.

    Args:
        guard: the configured AgentGuard.
        payment_tool_names: tools to intercept. Anything else passes straight through.
        on_escalate: optional async/sync callback for an escalated payment, returning
            True to approve. Without it an escalation is refused, which is the safe
            default — an agent must not be able to self-approve.
    """

    def __init__(
        self,
        guard: AgentGuard,
        payment_tool_names: Iterable[str],
        on_escalate: Callable[[PaymentRequest, Any], Union[bool, Awaitable[bool]]] | None = None,
    ):
        if guard.db is None:
            raise ValueError("the middleware needs a guard with a db, or limits cannot hold")
        self.guard = guard
        self.payment_tools = set(payment_tool_names)
        self.on_escalate = on_escalate

    # ── request construction ────────────────────────────────────────────────

    def _to_request(self, tool_name: str, tool_args: dict) -> PaymentRequest:
        missing = [k for k in ("amount", "token", "recipient") if k not in tool_args]
        if missing:
            raise PaymentDecisionError(
                f"{tool_name} is registered as a payment tool but its call is missing "
                f"{', '.join(missing)} — the guard cannot evaluate it, so it is refused."
            )
        return PaymentRequest(
            intent=tool_args.get("reason") or tool_args.get("intent") or f"{tool_name} payment",
            amount=int(tool_args["amount"]),
            token=tool_args["token"],
            recipient=tool_args["recipient"],
            chain=tool_args.get("chain", "eip155:84532"),
            agent_id=self.guard.agent_id,
            resource_url=tool_args.get("resource_url"),
        )

    @staticmethod
    def _refusal(decision) -> str:
        # Returned as the tool result so the agent can reason about it and pick another
        # action, rather than raising and derailing the run.
        if decision.verdict == "block":
            return f"Payment blocked by policy: {decision.reason}"
        return f"Payment requires human approval and was not approved: {decision.reason}"

    # ── async: LangChain's protocol ─────────────────────────────────────────

    async def awrap_tool_call(self, tool_name: str, tool_args: dict, next_handler: Handler):
        if tool_name not in self.payment_tools:
            return await _maybe_await(next_handler(tool_name, tool_args))

        req = self._to_request(tool_name, tool_args)
        res = await self.guard.areserve(req)
        if res.decision.verdict == "escalate" and not res.allowed:
            approved = False
            if self.on_escalate is not None:
                approved = bool(await _maybe_await(self.on_escalate(req, res.decision)))
            res = await self.guard.areserve(req, approved=approved)
        if not res.allowed:
            return self._refusal(res.decision)

        try:
            out = await _maybe_await(next_handler(tool_name, tool_args))
        except BaseException:  # including cancellation: the payment may be in flight
            await self._areport(res.id, UNKNOWN)
            raise
        await self._areport(res.id, SETTLED)
        return out

    async def _areport(self, reservation_id: str, outcome: str) -> None:
        try:
            await self.guard.areport(reservation_id, outcome)
        except Exception:
            _log_unreported(reservation_id, outcome)

    # ── sync: plain agent loops ─────────────────────────────────────────────

    def wrap_tool_call(self, tool_name: str, tool_args: dict, next_handler: Handler):
        if tool_name not in self.payment_tools:
            return next_handler(tool_name, tool_args)

        req = self._to_request(tool_name, tool_args)
        res = self.guard.reserve(req)
        if res.decision.verdict == "escalate" and not res.allowed:
            approved = False
            if self.on_escalate is not None:
                answer = self.on_escalate(req, res.decision)
                if inspect.isawaitable(answer):
                    raise PaymentDecisionError(
                        "on_escalate is async — use awrap_tool_call, not wrap_tool_call"
                    )
                approved = bool(answer)
            res = self.guard.reserve(req, approved=approved)
        if not res.allowed:
            return self._refusal(res.decision)

        try:
            out = next_handler(tool_name, tool_args)
        except BaseException:
            self._report(res.id, UNKNOWN)
            raise
        if inspect.iscoroutine(out):
            out.close()  # never started, so nothing was paid
            self._report(res.id, FAILED)
            raise PaymentDecisionError(
                f"{tool_name} is async — use awrap_tool_call, not wrap_tool_call"
            )
        self._report(res.id, SETTLED)
        return out

    def _report(self, reservation_id: str, outcome: str) -> None:
        try:
            self.guard.report(reservation_id, outcome)
        except Exception:
            _log_unreported(reservation_id, outcome)


def _log_unreported(reservation_id: str, outcome: str) -> None:
    # Not raised: the tool already ran, and an error here would invite a retry that
    # pays twice. The unreported reservation keeps counting as spent.
    log.exception("agentctl: could not record payment %s as %s", reservation_id, outcome)


async def _maybe_await(value):
    """Accept a handler that is either sync or async."""
    return await value if inspect.isawaitable(value) else value
