# agentctl (Python)

Python bindings for [agentctl](../../README.md). A thin wrapper that bridges to the
TypeScript decision engine via the `agentctl eval` JSON command — one engine, no
policy/behavioral/intent logic duplicated in Python.

## Requirements

- Python 3.9+ and Node.js 22.13+.
- The agentctl CLI, looked for in this order: `AGENTCTL_CLI` (a command or a `cli.js`), this
  repository's build (`pnpm -r build`), `agentctl` on `PATH`. `NODE_BIN` picks the node binary.

## Usage

```python
from agentctl import SETTLED, AgentGuard, PaymentRequest

guard = AgentGuard({
    "rules": [
        {"type": "spend-cap", "window": "day", "maxAmount": 20, "escalateAbove": 2},
        {"type": "allowlist", "mode": "recipients", "entries": ["0x1111…"], "enforce": True},
    ],
    "anomalyThreshold": 0.8,
    "anomalyAction": "escalate",
})

payment = PaymentRequest(
    intent="weather data for trip",
    amount=1_500_000,             # token units (USDC 6 decimals)
    token="0x036CbD…",
    recipient="0x1111…",
)

res = guard.reserve(payment)      # decides, and holds the budget
if res.allowed:
    tx = send_payment(payment)    # your code
    guard.report(res.id, SETTLED, tx_hash=tx)
else:
    print(res.decision.verdict, res.decision.reason)
```

Import `SETTLED`, `FAILED` and `UNKNOWN` from `agentctl`. **Report every reservation**: one
that is never reported counts as spent. Use `FAILED` only when the payment certainly never
left, and `UNKNOWN` when in doubt.

On an `escalate` verdict, ask a person and call `guard.reserve(payment, approved=answer)`.

`guard.evaluate(payment)` is a dry run: it sees past spending but holds nothing. All of these
have async versions: `areserve`, `areport`, `aevaluate`. If a reservation is cancelled, or the engine
does not answer within 90 seconds, the budget is given back and nothing may be paid.

### Where the limits are remembered

Daily and hourly caps, rate limits and known recipients are kept in the audit log: a SQLite
path or Postgres URL passed as `db=`, else `$AUDIT_DB_PATH`, else `./agentctl.sqlite`. Every
process of one agent must use the same log and the same `agent_id`. `session` caps are
rejected, because each call is a new engine process.

If that log is altered by anything other than agentctl, payments are blocked until someone
reviews it and runs `agentctl audit --agent <id> --accept`. Set `AGENTCTL_INTEGRITY_DIR` to
also catch a wiped or restored database; the main README explains how.

### LangChain

`pip install "agentctl[langchain]"` (LangChain 1.x), then:

```python
from agentctl.langchain import PaymentMiddleware
from langchain.agents import create_agent

agent = create_agent(
    model,
    tools=[pay_for_api, search],
    middleware=[PaymentMiddleware(guard, ["pay_for_api"], amount_unit="usd")],
)
```

It reads the tool's `amount` and `recipient` arguments, and `token`, `chain`, `reason` and
`resource_url` if there are any. **`amount_unit` says what `amount` means**: `"usd"` for dollars paid
in USDC, `"units"` for the token's smallest units. An amount that is not exact is refused.

The middleware reserves, runs the tool and reports for you. A tool that returns is recorded as
settled, and one that raises, or returns an error message, as unknown; both count as spent. A
refused payment goes back to the model as an error message and the tool never runs. Pass
`on_escalate=` to ask a person; without it an escalation is refused.

### Other frameworks

`AgentctlPaymentMiddleware` takes the same arguments and imports no framework:

```python
from agentctl import AgentctlPaymentMiddleware

mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"], amount_unit="usd")
result = await mw.awrap_tool_call(tool_name, tool_args, next_handler)
```

Policies use US dollars. Amounts in `PaymentRequest` are whole token units.
