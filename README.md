# agentctl

**A policy & observability layer for autonomous AI agent payments.**

agentctl sits between an AI agent and its wallet: it enforces spending policy and
produces a tamper-evident audit trail for every autonomous x402 payment. It is the
safety + audit layer that agent-wallet providers assume you'll build yourself.

- **Not a wallet** — it never holds keys or custody. It wraps wallets you already use.
- **Not a facilitator** — it decides whether a payment _should_ proceed, then hands
  signing + settlement to the real x402 client / facilitator.
- **Harm reduction, not a guarantee** — it narrows the attack surface; it does not
  eliminate it.

## Status

Pre-release (0.1.0), tested on **Base Sepolia**. The packages are not published yet: build from source.

**What it does**

- Three-layer decision engine: deterministic **policy** rules, **behavioral** anomaly scoring
  (EWMA baselines and an Isolation Forest), and LLM **intent** reconciliation →
  `allow | escalate | block`.
- Policy rules: spend-cap (tx/session/hour/day, with `escalateAbove`), allowlist, rate-limit,
  counterparty-novelty, time-window. Policies are validated strictly, and a payment in a token that
  no spend cap covers is blocked.
- Natural language → policy compiler (Anthropic or local Ollama, validated output).
- x402 through the official `@x402/*` packages: the guard decides before the wallet signs, checks
  what was actually signed, and records the outcome. Works with EVM (Base) and Solana.
- Spending limits that hold across parallel payments, processes and restarts, because budget is
  reserved in the audit log before signing.
- Wallet adapters: `viem` (local key), `cdp` (Coinbase server wallet), and `circle` and `privy`
  through a remote-signer bridge. The last three need the provider's own SDK, and none of them has
  been exercised against the live provider yet.
- EIP-3009 (USDC) and Permit2 signing and inspection.
- Human approval by callback, in-process queue or HMAC-signed webhook; a **circuit breaker** that
  freezes a misbehaving agent; facilitator failover; OpenTelemetry spans.
- Tamper-evident audit log in SQLite or **Postgres**, Merkle-batched and anchored on-chain through
  `AuditAnchor.sol`.
- Policy backtesting, spending analytics, an HTTP control plane, and Python bindings with a
  LangChain middleware.

Anchoring runs unattended when `anchor.intervalMs` and a committer key are both set: each tick
reconciles (releasing batches a reorg dropped), then flushes. `guard.anchorNow()` forces a cycle;
`guard.stopAnchoring()` halts it. Payments to Solana recipients are logged and tamper-checked locally,
but not anchored: the contract stores EVM addresses.

**Not built**: framework packages for TypeScript (use the framework-agnostic `wrapPaymentTool`),
`execute()` on Solana (use `guardedFetch`), and any connection between the engine and the Rust sidecar.

**Live on Base Sepolia.** `AuditAnchor` is deployed and verified at
[`0xbF41b6eb9349999c6687A360dc26C9227F962047`](https://sepolia.basescan.org/address/0xbf41b6eb9349999c6687a360dc26c9227f962047).
A real x402 payment has settled through the `https://x402.org/facilitator` testnet
facilitator ($0.10 USDC, tx
[`0xdc9aa815…`](https://sepolia.basescan.org/tx/0xdc9aa8157fbf70f95dcdcd0bacea56cb3c17b02a5481ac7dd05366e319447561)),
the allow/escalate/block trail was anchored as batch #0, and all three entries verify
on-chain from a third party holding no private key.

## Layout

```
packages/core    @agentctl/core   — engine, adapters, x402, audit, breaker, approvals
packages/server  @agentctl/server — HTTP control plane over a guard
packages/cli     @agentctl/cli    — the agentctl command (check/simulate/report/serve/…)
packages/python  agentctl         — thin Python bindings + LangChain middleware
crates/          agentctl-engine  — optional Rust hot-path sidecar (HTTP)
contracts        Foundry project  — AuditAnchor.sol
skills/          x402-payment-guard — agent skill, one Python file with no dependencies
```

The [payment guard skill](skills/x402-payment-guard/SKILL.md) is a **separate, smaller
implementation** of the spending rules for agents that cannot install packages. It does not share a
log or a policy file with the engine, and has no behavioral or intent checks and no on-chain anchor.

The Rust sidecar is a **standalone service** for operators screening high payment volume:
`POST /score` (Isolation Forest) and `POST /inspect/{eip3009,permit2}` (EIP-712 digest +
signer recovery), with its digests cross-checked byte-for-byte against viem's
`hashTypedData`. **The TypeScript engine does not call it.** It listens on loopback unless
`AGENTCTL_ENGINE_TOKEN` is set. Build/test with
`cargo test --manifest-path crates/agentctl-engine/Cargo.toml`.

The Python bindings bridge to the TypeScript engine via `agentctl eval` (one decision engine, no
duplicated logic) and share its audit log, so limits hold across Python calls and alongside
TypeScript processes of the same agent. See [packages/python](packages/python/README.md).

## Install & build

Needs Node.js 22.13 or newer.

```bash
pnpm install
pnpm -r build
pnpm -r test          # vitest
forge test --root contracts
```

## SDK quickstart

```ts
import { createGuard, ViemAdapter } from "@agentctl/core";
import { createGuardedFetch } from "@agentctl/core/x402";

const guard = await createGuard({
  wallet: new ViemAdapter({ privateKey: process.env.AGENT_PRIVATE_KEY as `0x${string}` }),
  policy: {
    naturalLanguage: "max $20/day, escalate anything over $2, only pay services you've used before",
    agentId: "research-agent-1",
  },
  llmApiKey: process.env.ANTHROPIC_API_KEY,
});

// Drop-in fetch: every x402 402 flows through policy + behavioral + intent checks.
const guardedFetch = await createGuardedFetch(guard);
const res = await guardedFetch("https://api.example/paid", {
  headers: { "x-agent-intent": "tomorrow's forecast for trip planning" },
});
```

`guard.evaluate(req)` returns a decision without executing; `guard.execute(req)` settles
a programmatic USDC payment through the x402 facilitator. On Base mainnet it needs a `facilitatorUrl`
of your own: the default facilitator only serves testnets.

### State & persistence

Rolling policy state is **rebuilt from the audit log** when a guard is created, so limits
hold across restarts rather than silently resetting:

| State                                                               | Rebuilt from                                       | Horizon        |
| ------------------------------------------------------------------- | -------------------------------------------------- | -------------- |
| `hour` / `day` spend windows                                        | settled entries                                    | last 24h       |
| counterparty memory (`counterparty`, `behavioral-new-counterparty`) | settled entries                                    | full lookback  |
| EWMA baselines + Isolation Forest                                   | settled entries, replayed at their real timestamps | last 10 000    |
| circuit breaker                                                     | every recorded decision                            | its own window |

`session` is the deliberate exception: it means _this process run_ and never carries over.
Pass `hydrate: false` for a throwaway or pure dry-run guard, or `hydrateLookbackMs` to
change the 30-day default.

```ts
const guard = await createGuard({ wallet, policy, auditStore: "./agentctl.sqlite" });
// day/hour caps, known counterparties and baselines are already warm here
```

### Escalation webhook contract

`createWebhookEscalation` signs `${timestamp}.${body}` (Stripe-style) and sends
`x-agentctl-signature` + `x-agentctl-timestamp`. The approver must reply `200` with
`{ "approved": true, "nonce": "<the event's nonce>" }` **and sign its own response the
same way** — an unsigned 200 is not enough to move money. Set
`requireSignedResponse: false` only for a trusted transport. Verify inbound requests with
`verifyWebhook(secret, body, signature, timestamp)`, which enforces a 5-minute replay
window by default.

## CLI

```bash
# Dry-run a payment (sample policy if --policy is omitted). Exit code: 0 allowed, 2 blocked,
# 3 needs approval, 1 error
agentctl check --amount 15 --recipient 0x9999…99 --intent "buy compute"

# Compile a natural-language policy to JSON — Anthropic (needs ANTHROPIC_API_KEY),
# or a local Ollama (no API key: `ollama serve` + `ollama pull llama3.2`)
agentctl policy create --agent research-agent-1 \
  --text "max \$20/day, escalate over \$2, only known APIs"

# allow → escalate → block on made-up payments, recorded to the audit log
agentctl demo

agentctl audit                       # show the trail; exit 2 if it was altered
agentctl audit --verify              # check entries against the chain; exit 1 if inconclusive
agentctl watch --agent my-agent      # follow the log
agentctl report                      # spending and risk summary
agentctl simulate --policy new.json  # what would this policy have done to past payments?
agentctl serve --policy policy.json  # HTTP control plane for one agent
```

Every command reads the log from `--db`, else `AUDIT_DB_PATH`, else `./agentctl.sqlite`.

`serve` answers `/evaluate`, `/breaker` and `/report`, with `/health` and `/ready` for probes. It
never pays, so it has no approvals of its own. To approve payments over HTTP, embed
`@agentctl/server` in the process that holds the paying guard. Without `AGENTCTL_TOKEN` it only
listens on this machine. `Dockerfile.server` packages it.

## On-chain audit anchor (manual)

```bash
# 1. Deploy AuditAnchor to Base Sepolia
forge script script/Deploy.s.sol --root contracts --rpc-url base_sepolia --broadcast
# 2. Set AUDIT_ANCHOR_ADDRESS + ANCHOR_COMMITTER_KEY + RPC_BASE_SEPOLIA in .env
# 3. guard.anchorAudit() batches unanchored entries and commits the root.
#    agentctl audit --verify then proves each entry against it.
```

## Honest limitations

1. **It cannot stop a sufficiently clever prompt injection.** If an injected intent is
   both benign-sounding and points at a plausible recipient, the intent reconciler may
   pass it. agentctl raises the bar; it is not impenetrable.
2. **Behavioral detection has a cold start.** With few observations it is rules-heavy and
   returns a near-zero score; it improves with traffic. Not clairvoyant on day one.
3. **The intent reconciler adds latency + cost.** Each semantic check is an LLM call, so
   it is gated by an amount threshold (default $1) rather than run on every micropayment.
4. **The anchor proves integrity and completeness, not correctness.** It proves an entry
   was recorded, unaltered — request, decision _and_ settlement outcome — at a known point
   in an unforkable per-operator history, and `--verify` cross-checks committed entry counts
   so a deletion shows up. It does _not_ prove the decision was right. It also cannot stop an
   operator from declining to anchor at all, or from anchoring a log that was already false
   when written.
5. **Coupled to x402's trajectory.** The policy/behavioral/audit layers are
   protocol-agnostic; the x402 adapter is the coupling point.
6. **Use _with_ provider-level controls, not instead of them.** Defense in depth: provider
   TEE caps are the hard floor, agentctl is the intelligent layer above.
7. **Intent checking has two halves with different reach.** A deterministic
   resource-binding check runs at _every_ amount: once a resource host has been paid, a
   later payment naming a different payee for that host is blocked. The _semantic_ LLM
   check only runs above a threshold (default $1), so sub-threshold traffic relies on the
   binding check plus the policy and behavioral layers — and the binding check cannot help
   on a first-ever payment to a host.
8. **Pending approvals do not survive a restart.** The approval queue holds live promises;
   a process that dies mid-escalation loses them, along with the request awaiting it. Nothing
   was signed, and that escalation is not in the audit log.
9. **Some state belongs to one process.** Resetting the circuit breaker thaws only the process that
   was asked. Two agents paying the same host on different ports are seen as paying different hosts.
10. **An unknown payment outcome counts as spent.** If a facilitator or resource server
    receives a signed payment and does not confirm it, the money may have moved, so the
    amount uses up the budget and is logged as `unconfirmed`. That includes a facilitator that
    answers "failed", since the signature stays valid until it expires. An unreliable counterparty
    can therefore exhaust a cap without being paid. Budget
    is reserved in the audit store, so processes sharing a SQLite file or Postgres database
    share one cap; a custom `AuditStore` without `reserve` enforces caps per process only.
    A payment abandoned by a crash also counts, and `agentctl audit` lists it as `OPEN`.

11. **Tamper detection is only as strong as what the attacker cannot reach.** Limits are rebuilt
    from the audit log, so every write is linked to the one before it, and a row edited, deleted
    or added outside agentctl blocks that agent's payments. Review it, then run
    `agentctl audit --agent <id> --accept`. By default the links sit in the same database, so
    someone who understands them can rebuild them, or wipe everything. Set
    `AGENTCTL_INTEGRITY_DIR` to a directory that database users cannot reach: it holds a secret
    key and the last known state, which exposes a rebuilt, wiped or rolled-back database too.
    Someone who controls the agent's own machine can still defeat it.

    Use one directory per audit log. Hosts sharing a log need the same `key` file, and each
    host only detects rollbacks past the state it has seen itself. Upgrade every process that
    writes to a log together, because rows from older versions look like tampering. If you turn
    the directory on for an existing log, run `--accept` once.

## Trust model of the audit anchor

Worth being precise about, since "tamper-evident" is doing a lot of work:

- **Each operator has one unforkable history.** `commitBatch` names the head it extends, so
  the contract rejects a second, conflicting chain. An operator cannot quietly rewrite the
  past; they can only stop extending it.
- **The leaf binds chain id, anchor address and operator**, so a Sepolia root is not a
  mainnet root, and a published root cannot be replayed under someone else's address.
- **Verification needs no secrets** — `agentctl audit --verify --operator <address>` works
  for a third party.
- **The committer key is the trust boundary.** It is hot: it signs on every flush. If it
  runs in the same process as the policy engine, one host compromise yields both the log and
  the anchoring authority. Run it out-of-process where you can, and treat key compromise as
  invalidating the guarantee retroactively — the contract is immutable and has no revocation.
- **Timestamps are sequencer-attested, not wall-clock proof.** On Base, `block.timestamp` is
  set by a single sequencer (bounded drift, 2s granularity). The anchor proves ordering and
  integrity, not "this happened at exactly 14:03 UTC".

## LLM provider

The policy compiler and intent check work with either:

- **Anthropic** (`ANTHROPIC_API_KEY`) — default if set.
- **Ollama**, local, zero API key — run `ollama serve` + `ollama pull llama3.2`, then either
  set `OLLAMA_BASE_URL` or pass `{ provider: "ollama" }` / `--provider ollama` explicitly.
  Both compilePolicy/IntentReconciler and the CLI accept `{ provider, baseUrl, model }`.
  If neither is configured the intent check is skipped; the policy and behavioral layers need no
  LLM. If the model cannot be reached the payment goes on without the check, but an answer that
  cannot be read escalates.

## Environment

See [.env.example](.env.example). Variables the code actually reads:

| Variable                                                                        | Read by                                                       |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| `ANTHROPIC_API_KEY`                                                             | policy compiler + intent reconciler (Anthropic provider)      |
| `OLLAMA_BASE_URL`, `OLLAMA_MODEL`                                               | policy compiler + intent reconciler (Ollama provider)         |
| `CDP_API_KEY_ID`, `CDP_API_KEY_SECRET`, `CDP_WALLET_SECRET`, `CDP_ACCOUNT_NAME` | `CdpAdapter`                                                  |
| `CIRCLE_API_KEY`, `CIRCLE_ENTITY_SECRET`                                        | `CircleAdapter`                                               |
| `PRIVY_APP_ID`, `PRIVY_APP_SECRET`                                              | `PrivyAdapter`                                                |
| `AUDIT_DB_PATH`                                                                 | default audit log: a SQLite path or Postgres URL              |
| `AGENTCTL_INTEGRITY_DIR`                                                        | key and last known state of the audit log (see limitation 11) |
| `AUDIT_ANCHOR_ADDRESS`, `ANCHOR_COMMITTER_KEY`, `RPC_BASE_SEPOLIA`, `RPC_BASE`  | `agentctl audit --verify`                                     |
| `AGENTCTL_TOKEN`                                                                | `agentctl serve`                                              |
| `AGENTCTL_CLI`, `NODE_BIN`                                                      | the Python bindings, to find the engine                       |
| `AGENTCTL_ENGINE_HOST`, `AGENTCTL_ENGINE_PORT`, `AGENTCTL_ENGINE_TOKEN`         | the Rust sidecar binary                                       |

Everything else is passed in code: the facilitator URL via `facilitatorUrl`, the wallet key
via `new ViemAdapter({ privateKey })`, the audit store via `auditStore`.

Base Sepolia USDC: `0x036CbD53842c5426634e7929541eC2318f3dCF7e`.

## Licence

[MIT](LICENSE).
