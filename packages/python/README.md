# agentctl (Python)

Python bindings for [agentctl](../../README.md). A thin wrapper that bridges to the
TypeScript decision engine via the `agentctl eval` JSON command — one engine, no
policy/behavioral/intent logic duplicated in Python.

## Requirements

- Node.js, and the built CLI (`pnpm -r build` at the repo root). Override the CLI
  location with `AGENTCTL_CLI=/path/to/cli.js` and the node binary with `NODE_BIN`.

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
have async versions: `areserve`, `areport`, `aevaluate`.

### Where the limits are remembered

Daily and hourly caps, rate limits and known recipients are kept in the audit log: a SQLite
path or Postgres URL passed as `db=`, else `$AUDIT_DB_PATH`, else `./agentctl.sqlite`. Every
process of one agent must use the same log and the same `agent_id`. `session` caps are
rejected, because each call is a new engine process.

If that log is altered by anything other than agentctl, payments are blocked until someone
reviews it and runs `agentctl audit --agent <id> --accept`. Set `AGENTCTL_INTEGRITY_DIR` to
also catch a wiped or restored database; the main README explains how.

### LangChain

```python
from agentctl import AgentctlPaymentMiddleware

mw = AgentctlPaymentMiddleware(guard, ["pay_for_api"])
# await mw.awrap_tool_call(tool_name, tool_args, next_handler)
```

The middleware reserves, runs the tool and reports for you. A tool that returns is recorded
as settled and one that raises as unknown; both count as spent. Refused payments return a
message instead of running the tool.

Policy uses the compiler-output shape (USD amounts); the TS engine converts to token
units. Amounts in `PaymentRequest` are in token units.
