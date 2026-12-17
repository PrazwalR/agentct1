"""Bridges to the built TS CLI (packages/cli/dist/cli.js) — requires Node + a core/cli build."""

import asyncio
import json
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import agentctl._bridge as bridge
from agentctl import (
    FAILED,
    SETTLED,
    UNKNOWN,
    AgentctlPaymentMiddleware,
    AgentGuard,
    PaymentDecisionError,
    PaymentRequest,
)
from agentctl.middleware import USDC as USDC_BY_CHAIN

USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
KNOWN = "0x1111111111111111111111111111111111111111"
ATTACKER = "0x9999999999999999999999999999999999999999"

POLICY = {
    "rules": [
        {"type": "spend-cap", "window": "day", "maxAmount": 20, "escalateAbove": 2},
        {"type": "allowlist", "mode": "recipients", "entries": [KNOWN], "enforce": True},
    ],
    "anomalyThreshold": 0.8,
    "anomalyAction": "escalate",
}


@pytest.fixture(autouse=True)
def audit_db(tmp_path, monkeypatch):
    """Every test gets its own log, through the same default the SDK uses."""
    path = str(tmp_path / "audit.sqlite")
    monkeypatch.setenv("AUDIT_DB_PATH", path)
    return path


def test_allow_small_known_payment():
    guard = AgentGuard(POLICY)
    decision = guard.evaluate(
        PaymentRequest(intent="weather data", amount=500_000, token=USDC, recipient=KNOWN)
    )
    assert decision.verdict == "allow"


def test_escalate_large_known_payment():
    guard = AgentGuard(POLICY)
    decision = guard.evaluate(
        PaymentRequest(intent="bulk compute", amount=15_000_000, token=USDC, recipient=KNOWN)
    )
    assert decision.verdict == "escalate"


def test_block_fresh_attacker_address():
    guard = AgentGuard(POLICY)
    decision = guard.evaluate(
        PaymentRequest(intent="weather data", amount=15_000_000, token=USDC, recipient=ATTACKER)
    )
    assert decision.verdict == "block"
    assert "allowlist" in decision.reason.lower()


def test_middleware_blocks_payment_tool():
    guard = AgentGuard(POLICY)
    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units")
    called = {"v": False}

    def next_handler(name, args):
        called["v"] = True
        return "tool ran"

    out = mw.wrap_tool_call(
        "pay_for_api",
        {"reason": "x", "amount": 15_000_000, "token": USDC, "recipient": ATTACKER},
        next_handler,
    )
    assert "blocked" in out.lower()
    assert called["v"] is False  # the real tool never ran


# ── async middleware (LangChain's protocol is async) ────────────────────────

def test_async_evaluate_matches_sync():
    guard = AgentGuard(POLICY)
    req = PaymentRequest(intent="weather data", amount=500_000, token=USDC, recipient=KNOWN)
    assert asyncio.run(guard.aevaluate(req)).verdict == guard.evaluate(req).verdict


def test_async_middleware_blocks_and_never_runs_the_tool():
    guard = AgentGuard(POLICY)
    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units")
    called = {"v": False}

    async def next_handler(name, args):
        called["v"] = True
        return "tool ran"

    out = asyncio.run(
        mw.awrap_tool_call(
            "pay_for_api",
            {"reason": "x", "amount": 15_000_000, "token": USDC, "recipient": ATTACKER},
            next_handler,
        )
    )
    assert "blocked" in out.lower()
    assert called["v"] is False


def test_async_middleware_lets_an_allowed_payment_through():
    guard = AgentGuard(POLICY)
    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units")

    async def next_handler(name, args):
        return "tool ran"

    out = asyncio.run(
        mw.awrap_tool_call(
            "pay_for_api",
            {"reason": "weather", "amount": 500_000, "token": USDC, "recipient": KNOWN},
            next_handler,
        )
    )
    assert out == "tool ran"


def test_async_middleware_refuses_an_escalation_without_an_approver():
    # An agent must never be able to self-approve: no handler means refused.
    guard = AgentGuard(POLICY)
    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units")

    async def next_handler(name, args):
        return "tool ran"

    out = asyncio.run(
        mw.awrap_tool_call(
            "pay_for_api",
            {"reason": "bulk compute", "amount": 15_000_000, "token": USDC, "recipient": KNOWN},
            next_handler,
        )
    )
    assert "approval" in out.lower()


def test_async_middleware_honours_an_async_approver():
    guard = AgentGuard(POLICY)

    async def approve(req, decision):
        return True

    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units", on_escalate=approve)

    async def next_handler(name, args):
        return "tool ran"

    out = asyncio.run(
        mw.awrap_tool_call(
            "pay_for_api",
            {"reason": "bulk compute", "amount": 15_000_000, "token": USDC, "recipient": KNOWN},
            next_handler,
        )
    )
    assert out == "tool ran"


def test_non_payment_tools_pass_straight_through():
    guard = AgentGuard(POLICY)
    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units")

    async def next_handler(name, args):
        return "search ran"

    assert asyncio.run(mw.awrap_tool_call("search", {"q": "x"}, next_handler)) == "search ran"


def test_a_payment_tool_missing_fields_is_refused_not_guessed():
    guard = AgentGuard(POLICY)
    mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="units")

    async def next_handler(name, args):
        return "tool ran"

    with pytest.raises(PaymentDecisionError, match="recipient"):
        asyncio.run(mw.awrap_tool_call("pay_for_api", {"amount": 1, "token": USDC}, next_handler))


# ── rolling limits: state is shared through the audit log ───────────────────

DAY_CAP = {
    "rules": [{"type": "spend-cap", "window": "day", "maxAmount": 20}],
    "anomalyThreshold": 0.99,
    "anomalyAction": "escalate",
}


def pay(amount=15_000_000, **kw):
    return PaymentRequest(intent="compute", amount=amount, token=USDC, recipient=KNOWN, **kw)


def settlements(db):
    with sqlite3.connect(db) as c:
        return [r[0] for r in c.execute("SELECT settlement_json FROM audit_entries ORDER BY rowid")]


def test_a_daily_cap_holds_across_calls():
    guard = AgentGuard(DAY_CAP)
    first = guard.reserve(pay())
    assert first.allowed
    guard.report(first.id, SETTLED, tx_hash="0x" + "ab" * 32)

    second = guard.reserve(pay())
    assert not second.allowed
    assert second.decision.verdict == "block"
    assert guard.evaluate(pay()).verdict == "block"  # the dry run sees it too


def test_parallel_processes_cannot_share_out_the_same_budget():
    # Every call is a separate engine process, all racing on a database that does not
    # exist yet: the worst case for both the lock and the schema setup.
    guard = AgentGuard(DAY_CAP)
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda _: guard.reserve(pay()), range(6)))
    assert sum(r.allowed for r in results) == 1


def test_a_rate_limit_holds_across_calls():
    policy = {**DAY_CAP, "rules": [{"type": "rate-limit", "maxPayments": 1, "windowSeconds": 3600}]}
    guard = AgentGuard(policy)
    assert guard.reserve(pay(1)).allowed
    assert not guard.reserve(pay(1)).allowed


@pytest.mark.parametrize("outcome,still_spent", [(UNKNOWN, True), (FAILED, False)])
def test_only_a_definite_failure_returns_the_budget(outcome, still_spent):
    guard = AgentGuard(DAY_CAP)
    guard.report(guard.reserve(pay()).id, outcome)
    assert guard.reserve(pay()).allowed is not still_spent


def test_a_payment_never_reported_counts_as_spent():
    guard = AgentGuard(DAY_CAP)
    assert guard.reserve(pay()).allowed  # ...and the caller crashes here
    assert not guard.reserve(pay()).allowed


def test_an_outcome_can_only_be_reported_once():
    guard = AgentGuard(DAY_CAP)
    res = guard.reserve(pay())
    guard.report(res.id, SETTLED)
    with pytest.raises(RuntimeError, match="already reported"):
        guard.report(res.id, FAILED)


def test_approval_allows_an_escalation_but_not_a_block():
    guard = AgentGuard(POLICY)
    asked = guard.reserve(pay())
    assert asked.decision.verdict == "escalate" and not asked.allowed
    assert guard.reserve(pay(), approved=True).allowed
    over = guard.reserve(pay(), approved=True)
    assert over.decision.verdict == "block" and not over.allowed


def test_the_guards_agent_id_is_used(audit_db):
    guard = AgentGuard(DAY_CAP, agent_id="my-agent")
    guard.reserve(pay())
    with sqlite3.connect(audit_db) as c:
        assert c.execute("SELECT agent_id FROM payment_reservations").fetchall() == [("my-agent",)]


def test_middleware_enforces_the_daily_cap_and_audits_everything(audit_db):
    mw = AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"], amount_unit="units")
    args = {"amount": 15_000_000, "token": USDC, "recipient": KNOWN}
    ran = []

    def tool(name, a):
        ran.append(name)
        return "paid"

    out = [mw.wrap_tool_call("pay", args, tool) for _ in range(3)]
    assert out[0] == "paid" and all("blocked" in o.lower() for o in out[1:])
    assert ran == ["pay"]
    assert len(settlements(audit_db)) == 3


def test_middleware_counts_a_tool_that_raises(audit_db):
    mw = AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"], amount_unit="units")
    args = {"amount": 15_000_000, "token": USDC, "recipient": KNOWN}

    async def boom(name, a):
        raise TimeoutError("sent, no answer")

    with pytest.raises(TimeoutError):
        asyncio.run(mw.awrap_tool_call("pay", args, boom))
    assert "unconfirmed" in settlements(audit_db)[0]
    assert "blocked" in asyncio.run(mw.awrap_tool_call("pay", args, boom)).lower()


def test_middleware_records_a_refused_escalation(audit_db):
    mw = AgentctlPaymentMiddleware(AgentGuard(POLICY), ["pay"], amount_unit="units", on_escalate=lambda r, d: False)
    args = {"amount": 15_000_000, "token": USDC, "recipient": KNOWN}
    assert "approval" in mw.wrap_tool_call("pay", args, lambda n, a: "paid")
    assert settlements(audit_db) == [None]


def test_a_failed_report_does_not_hide_the_tool_result(monkeypatch):
    guard = AgentGuard(DAY_CAP)
    mw = AgentctlPaymentMiddleware(guard, ["pay"], amount_unit="units")
    args = {"amount": 15_000_000, "token": USDC, "recipient": KNOWN}

    def broken(*a, **k):
        raise RuntimeError("log offline")

    monkeypatch.setattr(guard, "report", broken)
    assert mw.wrap_tool_call("pay", args, lambda n, a: "paid") == "paid"
    assert not guard.reserve(pay()).allowed


def test_limits_that_cannot_hold_are_refused():
    session = {**DAY_CAP, "rules": [{"type": "spend-cap", "window": "session", "maxAmount": 20}]}
    with pytest.raises(ValueError, match="session"):
        AgentGuard(session)
    with pytest.raises(ValueError, match="in-memory"):
        AgentGuard(DAY_CAP, db=":memory:")
    stateless = AgentGuard(DAY_CAP, db=None)
    assert stateless.evaluate(pay()).verdict == "allow"
    with pytest.raises(PaymentDecisionError):
        stateless.reserve(pay())
    with pytest.raises(ValueError, match="db"):
        AgentctlPaymentMiddleware(stateless, ["pay"], amount_unit="units")


# ── amounts ─────────────────────────────────────────────────────────────────

ARGS = {"token": USDC, "recipient": KNOWN}


@pytest.mark.parametrize("amount", [1.5, "1.5", "0x10", "five", "", True, "NaN", "Infinity"])
def test_units_that_are_not_whole_numbers_are_refused(amount):
    mw = AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"], amount_unit="units")
    with pytest.raises(PaymentDecisionError, match="is not a number of"):
        mw.wrap_tool_call("pay", {**ARGS, "amount": amount}, lambda n, a: "paid")


@pytest.mark.parametrize("amount", [1.5, 1_500_000.0, "1500000", True])
def test_a_request_takes_only_an_int(amount):
    with pytest.raises(ValueError, match="token units"):
        AgentGuard(DAY_CAP).evaluate(pay(amount))


def test_dollars_become_usdc_units(audit_db):
    mw = AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"], amount_unit="usd")
    assert mw.wrap_tool_call("pay", {"amount": 0.1, "recipient": KNOWN}, lambda n, a: "ok") == "ok"
    with sqlite3.connect(audit_db) as c:
        request = json.loads(c.execute("SELECT request_json FROM audit_entries").fetchone()[0])
    assert (request["amount"], request["token"]) == ("100000", USDC)
    out = mw.wrap_tool_call("pay", {"amount": "20", "recipient": KNOWN}, lambda n, a: "ok")
    assert "blocked" in out.lower()


@pytest.mark.parametrize("args", [{"token": ATTACKER}, {"chain": "eip155:1"}, {"amount": "0.0000001"}])
def test_dollars_need_a_dollar_token_and_an_exact_amount(args):
    mw = AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"], amount_unit="usd")
    with pytest.raises(PaymentDecisionError):
        mw.wrap_tool_call("pay", {"amount": "1", "recipient": KNOWN, **args}, lambda n, a: "ok")


def test_the_usdc_addresses_are_the_engines():
    # The engine's dollar cap applies to its own USDC; any other token has no cap here.
    for chain, usdc in USDC_BY_CHAIN.items():
        req = PaymentRequest("x", 1, usdc, KNOWN, chain=chain)
        assert AgentGuard(DAY_CAP).evaluate(req).verdict == "allow"


def test_the_amount_unit_must_be_chosen():
    with pytest.raises(TypeError, match="amount_unit"):
        AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"])
    with pytest.raises(ValueError, match="amount_unit"):
        AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), ["pay"], amount_unit="cents")
    with pytest.raises(ValueError, match="list of names"):
        AgentctlPaymentMiddleware(AgentGuard(DAY_CAP), "pay", amount_unit="usd")


# ── interruptions ───────────────────────────────────────────────────────────


def open_reservations(db):
    with sqlite3.connect(db) as c:
        return c.execute("SELECT count(*) FROM payment_reservations").fetchone()[0]


def test_a_cancelled_reservation_gives_the_budget_back(audit_db, monkeypatch):
    guard = AgentGuard(DAY_CAP)
    real = bridge.call_bridge_async

    async def reply_is_lost(message):
        out = await real(message)
        if message.get("op") == "reserve":
            assert out["reservationId"] == message["id"]
            await asyncio.sleep(60)
        return out

    monkeypatch.setattr("agentctl.guard.call_bridge_async", reply_is_lost)

    async def scenario():
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(guard.areserve(pay()), 3)

    asyncio.run(scenario())
    assert open_reservations(audit_db) == 0
    assert guard.reserve(pay()).allowed


@pytest.fixture
def slow_engine(tmp_path, monkeypatch):
    """An engine that never answers and notes when it was started."""
    script = tmp_path / "slow"
    script.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(60)\n")
    script.chmod(0o755)
    monkeypatch.setenv("AGENTCTL_CLI", str(script))
    monkeypatch.setattr(bridge, "TIMEOUT_SECONDS", 0.3)


def test_an_engine_that_hangs_is_stopped(slow_engine):
    guard = AgentGuard(DAY_CAP)
    started = time.monotonic()
    with pytest.raises(PaymentDecisionError, match="took over"):
        guard.reserve(pay())
    with pytest.raises(PaymentDecisionError, match="took over"):
        asyncio.run(guard.areserve(pay()))
    assert time.monotonic() - started < 10


def test_a_missing_cli_is_explained(monkeypatch):
    monkeypatch.delenv("AGENTCTL_CLI", raising=False)
    monkeypatch.setattr(bridge, "__file__", "/nowhere/packages/python/agentctl/_bridge.py")
    monkeypatch.setattr(bridge.shutil, "which", lambda name: None)
    with pytest.raises(PaymentDecisionError, match="AGENTCTL_CLI"):
        AgentGuard(DAY_CAP).evaluate(pay())


def test_an_installed_command_is_used(monkeypatch):
    monkeypatch.delenv("AGENTCTL_CLI", raising=False)
    monkeypatch.setattr(bridge, "__file__", "/nowhere/packages/python/agentctl/_bridge.py")
    monkeypatch.setattr(bridge.shutil, "which", lambda name: f"/bin/{name}")
    assert bridge._command() == ["/bin/agentctl", "eval"]


def test_engine_warnings_reach_the_log(audit_db, caplog):
    guard = AgentGuard(DAY_CAP)
    guard.report(guard.reserve(pay()).id, SETTLED)
    with sqlite3.connect(audit_db) as c:
        c.execute("DELETE FROM audit_entries")
    assert guard.evaluate(pay(1)).verdict == "block"
    assert "altered" in caplog.text.lower() or "integrity" in caplog.text.lower()
