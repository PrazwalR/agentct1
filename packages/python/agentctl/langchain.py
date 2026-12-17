"""LangChain middleware: `create_agent(..., middleware=[PaymentMiddleware(guard, [...])])`.

Needs `pip install "agentctl[langchain]"` (langchain 1.x).
"""

from __future__ import annotations

from typing import Any

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage

from .guard import SETTLED, UNKNOWN, PaymentDecisionError
from .middleware import AgentctlPaymentMiddleware

__all__ = ["PaymentMiddleware"]


class _Gate(AgentctlPaymentMiddleware):
    def _outcome(self, result: Any) -> str:
        # LangChain can turn an exception inside the tool into an error message.
        return UNKNOWN if getattr(result, "status", None) == "error" else SETTLED


class PaymentMiddleware(AgentMiddleware):
    """Gate payment tools behind an agentctl guard.

    Takes the arguments of :class:`agentctl.AgentctlPaymentMiddleware`. A refused payment
    comes back to the model as an error message from the tool, which never runs.
    """

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__()
        self._gate = _Gate(*args, **kwargs)

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        try:
            out = self._gate.wrap_tool_call(
                call["name"], call["args"], lambda _name, _args: handler(request)
            )
        except PaymentDecisionError as err:
            out = str(err)
        return _as_message(out, call)

    async def awrap_tool_call(self, request, handler):
        call = request.tool_call
        try:
            out = await self._gate.awrap_tool_call(
                call["name"], call["args"], lambda _name, _args: handler(request)
            )
        except PaymentDecisionError as err:
            out = str(err)
        return _as_message(out, call)


def _as_message(out: Any, call: dict) -> Any:
    """LangChain's own handler never returns text, so text is a refusal."""
    if not isinstance(out, str):
        return out
    return ToolMessage(content=out, tool_call_id=call["id"], name=call["name"], status="error")
