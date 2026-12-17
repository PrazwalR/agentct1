"""Payment-tool middleware for any agent loop.

Routes payment-tool calls through the agentctl guard before they execute. It imports no
framework: call `wrap_tool_call` (or `awrap_tool_call` from async code) around your own tool
dispatch. For LangChain use `agentctl.langchain`, which plugs into `create_agent`.

Budget is reserved before the tool runs. If the tool returns, the payment is recorded
as settled; if it raises, as unknown, because it may have paid before failing. Both
count as spent.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from decimal import Decimal, InvalidOperation
from typing import Any, Awaitable, Callable, Iterable, Union

from .guard import FAILED, SETTLED, UNKNOWN, AgentGuard, PaymentDecisionError, PaymentRequest

log = logging.getLogger(__name__)

Handler = Callable[[str, dict], Union[Any, Awaitable[Any]]]

DEFAULT_CHAIN = "eip155:84532"

#: The dollar token of each chain, for tools that take dollar amounts.
USDC = {
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
}


class AgentctlPaymentMiddleware:
    """Gate a named set of payment tools behind the guard.

    Args:
        guard: the configured AgentGuard.
        payment_tool_names: tools to intercept. Anything else passes straight through.
        amount_unit: what a tool's `amount` argument means. "usd": dollars, paid in USDC
            ("1.50"). "units": the token's smallest units (1500000 for the same). There is
            no default, because reading one as the other makes every cap useless.
        on_escalate: optional async/sync callback for an escalated payment, returning
            True to approve. Without it an escalation is refused, which is the safe
            default — an agent must not be able to self-approve.
    """

    def __init__(
        self,
        guard: AgentGuard,
        payment_tool_names: Iterable[str],
        *,
        amount_unit: str,
        on_escalate: Callable[[PaymentRequest, Any], Union[bool, Awaitable[bool]]] | None = None,
    ):
        if guard.db is None:
            raise ValueError("the middleware needs a guard with a db, or limits cannot hold")
        if amount_unit not in ("usd", "units"):
            raise ValueError('amount_unit must be "usd" or "units"')
        if isinstance(payment_tool_names, str):
            raise ValueError("payment_tool_names must be a list of names, not one string")
        self.guard = guard
        self.payment_tools = set(payment_tool_names)
        self.amount_unit = amount_unit
        self.on_escalate = on_escalate

    # ── request construction ────────────────────────────────────────────────

    def _to_request(self, tool_name: str, tool_args: dict) -> PaymentRequest:
        usd = self.amount_unit == "usd"
        needed = ("amount", "recipient") if usd else ("amount", "token", "recipient")
        missing = [k for k in needed if tool_args.get(k) is None]
        if missing:
            raise PaymentDecisionError(
                f"{tool_name} is registered as a payment tool but its call is missing "
                f"{', '.join(missing)} — the guard cannot evaluate it, so it is refused."
            )
        chain = tool_args.get("chain") or DEFAULT_CHAIN
        token = tool_args.get("token")
        if usd:
            dollars = USDC.get(chain)
            if dollars is None or str(token or "usdc").lower() not in ("usdc", dollars.lower()):
                raise PaymentDecisionError(
                    f"{tool_name} pays a dollar amount in {token or 'USDC'} on {chain}, whose "
                    'units are not known; use amount_unit="units"'
                )
            token = dollars
        return PaymentRequest(
            intent=tool_args.get("reason") or tool_args.get("intent") or f"{tool_name} payment",
            amount=_units(tool_args["amount"], 6 if usd else 0),
            token=token,
            recipient=tool_args["recipient"],
            chain=chain,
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

    def _outcome(self, result: Any) -> str:
        """What a tool's result says about the payment. Frameworks may know more."""
        return SETTLED

    # ── async ───────────────────────────────────────────────────────────────

    async def awrap_tool_call(self, tool_name: str, tool_args: dict, next_handler: Handler):
        if tool_name not in self.payment_tools:
            return await _maybe_await(next_handler(tool_name, tool_args))

        req = self._to_request(tool_name, tool_args)
        res = await self.guard.areserve(req)
        if res.decision.verdict == "escalate" and not res.allowed:
            approved = False
            if self.on_escalate is not None:
                approved = await _maybe_await(self.on_escalate(req, res.decision)) is True
            res = await self.guard.areserve(req, approved=approved)
        if not res.allowed:
            return self._refusal(res.decision)

        try:
            out = await _maybe_await(next_handler(tool_name, tool_args))
        except BaseException:  # including cancellation: the payment may be in flight
            await self._areport(res.id, UNKNOWN)
            raise
        await self._areport(res.id, self._outcome(out))
        return out

    async def _areport(self, reservation_id: str, outcome: str) -> None:
        try:
            await asyncio.shield(self.guard.areport(reservation_id, outcome))
        except Exception:
            _log_unreported(reservation_id, outcome)

    # ── sync ────────────────────────────────────────────────────────────────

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
                    _discard(answer)
                    raise PaymentDecisionError(
                        "on_escalate is async — use awrap_tool_call, not wrap_tool_call"
                    )
                approved = answer is True
            res = self.guard.reserve(req, approved=approved)
        if not res.allowed:
            return self._refusal(res.decision)

        try:
            out = next_handler(tool_name, tool_args)
        except BaseException:
            self._report(res.id, UNKNOWN)
            raise
        if inspect.isawaitable(out):
            # A coroutine has not started, so nothing was paid. A task may be running.
            self._report(res.id, FAILED if inspect.iscoroutine(out) else UNKNOWN)
            _discard(out)
            raise PaymentDecisionError(
                f"{tool_name} is async — use awrap_tool_call, not wrap_tool_call"
            )
        self._report(res.id, self._outcome(out))
        return out

    def _report(self, reservation_id: str, outcome: str) -> None:
        try:
            self.guard.report(reservation_id, outcome)
        except Exception:
            _log_unreported(reservation_id, outcome)


def _units(amount: Any, decimals: int) -> int:
    """Exact token units. Rounding a payment would approve an amount nobody asked for."""
    try:
        units = Decimal(str(amount)).scaleb(decimals)
        if units == units.to_integral_value():
            return int(units)
    except (InvalidOperation, OverflowError, ValueError):
        pass
    unit = "US dollars with at most 6 decimals" if decimals else "whole token units"
    raise PaymentDecisionError(f"amount {amount!r} is not a number of {unit}, so it is refused")


def _discard(awaitable: Any) -> None:
    if inspect.iscoroutine(awaitable):
        awaitable.close()


def _log_unreported(reservation_id: str, outcome: str) -> None:
    # Not raised: the tool already ran, and an error here would invite a retry that
    # pays twice. The unreported reservation keeps counting as spent.
    log.exception("agentctl: could not record payment %s as %s", reservation_id, outcome)


async def _maybe_await(value):
    """Accept a handler that is either sync or async."""
    return await value if inspect.isawaitable(value) else value
