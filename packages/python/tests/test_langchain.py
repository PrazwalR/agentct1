"""The middleware inside a real LangChain agent, with a scripted model."""

import asyncio
import sqlite3

import pytest

pytest.importorskip("langchain.agents.middleware")

from langchain.agents import create_agent  # noqa: E402
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel  # noqa: E402
from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402

from agentctl import AgentGuard  # noqa: E402
from agentctl.langchain import PaymentMiddleware  # noqa: E402

KNOWN = "0x1111111111111111111111111111111111111111"
DAY_CAP = {
    "rules": [{"type": "spend-cap", "window": "day", "maxAmount": 20}],
    "anomalyThreshold": 0.99,
    "anomalyAction": "escalate",
}


class Model(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "audit.sqlite")


def run(db, *calls, use_async=False, fail=False):
    paid = []

    @tool
    def pay(amount: float, recipient: str) -> str:
        """Pay someone in dollars."""
        paid.append(amount)
        if fail:
            raise TimeoutError("sent, no answer")
        return "paid"

    @tool
    def search(q: str) -> str:
        """Search."""
        return "found"

    replies = [
        AIMessage("", tool_calls=[{"name": name, "args": args, "id": str(i)}])
        for i, (name, args) in enumerate(calls)
    ]
    agent = create_agent(
        Model(messages=iter([*replies, AIMessage("done")])),
        [pay, search],
        middleware=[PaymentMiddleware(AgentGuard(DAY_CAP, db=db), ["pay"], amount_unit="usd")],
    )
    state = {"messages": [("user", "go")]}
    out = asyncio.run(agent.ainvoke(state)) if use_async else agent.invoke(state)
    return paid, [m for m in out["messages"] if isinstance(m, ToolMessage)]


@pytest.mark.parametrize("use_async", [False, True])
def test_an_agent_cannot_pay_past_the_cap(db, use_async):
    args = {"amount": 15, "recipient": KNOWN}
    calls = [("search", {"q": "x"}), ("pay", args), ("pay", args)]
    paid, results = run(db, *calls, use_async=use_async)
    assert paid == [15]
    assert [r.content for r in results[:2]] == ["found", "paid"]
    assert results[2].status == "error" and "blocked by policy" in results[2].content


def test_a_call_that_cannot_be_judged_goes_back_to_the_model(db):
    paid, results = run(db, ("pay", {"amount": 0.0000001, "recipient": KNOWN}))
    assert paid == []
    assert results[0].status == "error" and "refused" in results[0].content


def test_a_tool_that_raises_counts_as_spent(db):
    with pytest.raises(TimeoutError):
        run(db, ("pay", {"amount": 15, "recipient": KNOWN}), fail=True)
    with sqlite3.connect(db) as c:
        assert "unconfirmed" in c.execute("SELECT settlement_json FROM audit_entries").fetchone()[0]
