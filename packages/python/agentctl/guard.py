"""Python-facing guard API. Thin wrapper over the TS engine bridge."""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from dataclasses import dataclass
from typing import List, Optional

from ._bridge import EngineTimeout, PaymentDecisionError, call_bridge, call_bridge_async

log = logging.getLogger(__name__)

DEFAULT_DB = "./agentctl.sqlite"

#: What happened to a reserved payment, for `AgentGuard.report`.
SETTLED = "settled"  # it went through
FAILED = "failed"  # it was definitely never sent: gives the budget back
UNKNOWN = "unknown"  # it may have gone through: still counts as spent


@dataclass
class PaymentRequest:
    intent: str
    amount: int  # token units (e.g. USDC 6 decimals: 100000 == $0.10)
    token: str
    recipient: str
    chain: str = "eip155:84532"
    agent_id: Optional[str] = None  # defaults to the guard's agent_id
    resource_url: Optional[str] = None


@dataclass
class PolicyCheck:
    id: str
    passed: bool
    severity: str
    message: str


@dataclass
class PolicyDecision:
    verdict: str  # "allow" | "block" | "escalate"
    risk_score: float
    reason: str
    checks: List[PolicyCheck]


@dataclass
class Reservation:
    """A decision and, if the payment may proceed, the id to report its outcome under."""

    decision: PolicyDecision
    id: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.id is not None


class AgentGuard:
    """Evaluates payments against a policy via the TS engine.

    Rolling limits (hour/day caps, rate limits, known counterparties) need memory, and
    every call runs in its own engine process, so that memory lives in the audit log at
    `db` (a SQLite path or Postgres URL; default $AUDIT_DB_PATH or ./agentctl.sqlite,
    the same as the TypeScript SDK). For the limits to hold, each payment must be::

        res = guard.reserve(req)          # decides AND holds the budget, atomically
        if res.allowed:
            tx = send_payment(...)
            guard.report(res.id, SETTLED, tx_hash=tx)

    A reservation that is never reported counts as spent. `evaluate` is a dry run: it
    sees past spending but reserves nothing. AgentctlPaymentMiddleware does all of this
    for you. With `db=None` only `evaluate` works, and it sees no history at all.

    `policy` is the compiler-output shape (USD amounts), e.g.::

        {
          "rules": [
            {"type": "spend-cap", "window": "day", "maxAmount": 20, "escalateAbove": 2},
            {"type": "allowlist", "mode": "recipients", "entries": ["0x.."], "enforce": True},
          ],
          "anomalyThreshold": 0.8,
          "anomalyAction": "escalate",
        }
    """

    def __init__(
        self,
        policy: dict,
        agent_id: str = "python-agent",
        db: Optional[str] = "",
    ):
        if db == ":memory:":
            raise ValueError("an in-memory log is lost between calls; use a file, or db=None")
        for rule in policy.get("rules", []):
            if rule.get("type") == "spend-cap" and rule.get("window") == "session":
                raise ValueError(
                    "a 'session' spend cap cannot be enforced from Python, where every "
                    "call is a new engine process; use window 'hour' or 'day'"
                )
        self.policy = policy
        self.agent_id = agent_id
        self.db = db if db != "" else os.environ.get("AUDIT_DB_PATH") or DEFAULT_DB

    def _request(self, req: PaymentRequest) -> dict:
        if not isinstance(req.amount, int) or isinstance(req.amount, bool):
            raise ValueError(f"amount must be a whole number of token units, not {req.amount!r}")
        return {
            "intent": req.intent,
            "amount": str(req.amount),
            "token": req.token,
            "recipient": req.recipient,
            "chain": req.chain,
            "agentId": req.agent_id or self.agent_id,
            "resourceUrl": req.resource_url,
            "db": self.db,
        }

    def _evaluate_message(self, req: PaymentRequest) -> dict:
        return {"policy": self.policy, "request": self._request(req)}

    def _reserve_message(self, req: PaymentRequest, approved: Optional[bool]) -> dict:
        self._require_db()
        # The id is chosen here so the budget can be given back even if the reply is lost.
        message = {"op": "reserve", "id": str(uuid.uuid4()), **self._evaluate_message(req)}
        if approved is not None:
            message["approved"] = approved
        return message

    def _report_message(self, reservation_id: str, outcome: str, tx_hash: Optional[str]) -> dict:
        self._require_db()
        return {
            "op": "report",
            "db": self.db,
            "id": reservation_id,
            "outcome": outcome,
            "txHash": tx_hash,
        }

    def _require_db(self) -> None:
        if self.db is None:
            raise PaymentDecisionError("this guard has db=None, so it cannot reserve budget")

    @staticmethod
    def _decision(out: dict) -> PolicyDecision:
        return PolicyDecision(
            verdict=out["verdict"],
            risk_score=out["riskScore"],
            reason=out["reason"],
            checks=[PolicyCheck(**c) for c in out.get("checks", [])],
        )

    def evaluate(self, req: PaymentRequest) -> PolicyDecision:
        """Evaluate one payment. Blocking — use `aevaluate` inside an async agent."""
        return self._decision(call_bridge(self._evaluate_message(req)))

    async def aevaluate(self, req: PaymentRequest) -> PolicyDecision:
        """Async evaluate, for async agent frameworks (LangChain, CrewAI, AutoGen)."""
        return self._decision(await call_bridge_async(self._evaluate_message(req)))

    def reserve(self, req: PaymentRequest, approved: Optional[bool] = None) -> Reservation:
        """Decide on a real payment and hold its budget. Pay only if `.allowed`.

        On an "escalate" verdict nothing is held yet: ask a person, then call again with
        `approved` set to their answer. Approval cannot override a hard block.
        """
        message = self._reserve_message(req, approved)
        try:
            return self._reservation(call_bridge(message))
        except (KeyboardInterrupt, EngineTimeout):
            try:
                self.report(message["id"], FAILED)
            except PaymentDecisionError as err:
                _log_not_returned(message["id"], err)
            raise

    async def areserve(self, req: PaymentRequest, approved: Optional[bool] = None) -> Reservation:
        """Async `reserve`."""
        message = self._reserve_message(req, approved)
        try:
            return self._reservation(await call_bridge_async(message))
        except (asyncio.CancelledError, EngineTimeout):
            # Nobody will receive the reservation, so nothing will be paid with it.
            try:
                await asyncio.shield(self.areport(message["id"], FAILED))
            except PaymentDecisionError as err:
                _log_not_returned(message["id"], err)
            raise

    def report(self, reservation_id: str, outcome: str, tx_hash: Optional[str] = None) -> None:
        """Record what happened: SETTLED, FAILED or UNKNOWN.

        Use FAILED only if the payment certainly never left; if in doubt, UNKNOWN.
        """
        call_bridge(self._report_message(reservation_id, outcome, tx_hash))

    async def areport(
        self, reservation_id: str, outcome: str, tx_hash: Optional[str] = None
    ) -> None:
        """Async `report`."""
        await call_bridge_async(self._report_message(reservation_id, outcome, tx_hash))

    def _reservation(self, out: dict) -> Reservation:
        return Reservation(decision=self._decision(out), id=out.get("reservationId"))


def _log_not_returned(reservation_id: str, err: Exception) -> None:
    # Usual when the engine was stopped before it reserved anything.
    log.info("agentctl: nothing to give back for %s (%s)", reservation_id, err)
