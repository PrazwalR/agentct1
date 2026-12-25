import { randomUUID } from "node:crypto";
import { isAddress, type Hex } from "viem";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import type { PaymentRequired, PaymentRequirements } from "@x402/fetch";
import { ExactEvmScheme, toClientEvmSigner } from "@x402/evm";
import { HTTPFacilitatorClient } from "@x402/core/http";
import { FailoverFacilitatorClient } from "./x402/facilitator.js";

import type {
  AuditEntry,
  IWalletAdapter,
  PaymentRequest,
  Policy,
  PolicyCheck,
  PolicyDecision,
  Settlement,
  Verdict,
} from "./types.js";
import { DEFAULT_TESTNET_FACILITATOR, getChain } from "./constants.js";
import { assertAuthorizationMatches, authorizationNonce } from "./x402/inspect.js";
import { makePublicClient as makePublicClientFor } from "./adapters/base.js";
import { PolicyEvaluator, type Reservation, type ReserveResult } from "./policy/evaluator.js";
import { compilePolicy } from "./policy/compiler.js";
import { BehavioralScorer, type BehavioralOptions } from "./behavioral/isolation.js";
import { IntentReconciler } from "./intent/reconcile.js";
import { ResourceRegistry } from "./intent/registry.js";
import { AuditLogger, recomputeEntryHash, type AnchorConfig } from "./audit/logger.js";
import type { AuditStore } from "./audit/store.js";
import {
  type GuardedFetchOptions,
  type IntentStore,
  type PendingPayment,
  headerValue,
  intentStore,
  requirementsToPaymentRequest,
} from "./x402/interceptor.js";
import { type WebhookEscalationOptions, createWebhookEscalation } from "./escalation/webhook.js";
import { decisionAttrs, paymentAttrs, withSpan } from "./tracing.js";
import { type ClientSvmSigner, registerSvmScheme } from "./x402/svm.js";
import { SOLANA_MAINNET_CAIP2 } from "./solana.js";
import { CircuitBreaker, type CircuitBreakerConfig } from "./circuit-breaker.js";
import type { ApprovalQueue } from "./approval-queue.js";
import type { LLMConfig } from "./llm/client.js";

export interface GuardConfig {
  /** Wallet adapter used for signing + execution. */
  wallet: IWalletAdapter;
  /** Policy — structured, or natural-language to be compiled. */
  policy: Policy | { naturalLanguage: string; agentId: string; chain?: string };
  /** Anthropic API key for NL policy compilation + intent checks. Shortcut for `llm: { apiKey }`. */
  llmApiKey?: string;
  /** LLM config for NL policy compilation + intent checks — pass { provider: "ollama" } for a
   *  local, zero-API-key option (needs `ollama serve` running). Overrides llmApiKey if both set. */
  llm?: LLMConfig;
  /**
   * Audit storage: "sqlite" (default), a SQLite path, a Postgres connection
   * string, or an AuditStore instance (for an embedded/in-memory store).
   */
  auditStore?: string | AuditStore;
  /**
   * Directory outside the audit database for a secret key and the last known state of
   * the log (default $AGENTCTL_INTEGRITY_DIR, else none). Recommended: it catches an
   * attacker who rewrites or rolls back the whole database, not just rows. Use one per
   * audit log; every process and host using that log needs the same key file.
   */
  integrityDir?: string;
  /** On-chain Merkle anchor config. */
  anchor?: AnchorConfig;
  /** x402 facilitator URL (default: Base Sepolia testnet facilitator). */
  facilitatorUrl?: string;
  /** Fallback facilitator URLs, tried in order if the primary throws. */
  facilitatorFallbackUrls?: string[];
  /** RPC override for balance reads / on-chain reads. */
  rpcUrl?: string;
  /** Called on an "escalate" verdict. Return true to approve. Default: deny. */
  onEscalation?: (req: PaymentRequest, decision: PolicyDecision) => Promise<boolean>;
  /** HMAC-signed webhook for human approval on escalate (used if onEscalation unset). */
  escalationWebhook?: WebhookEscalationOptions;
  /** Human-in-the-loop queue: escalated payments park here until resolve()d. */
  approvalQueue?: ApprovalQueue;
  /** Also accept Solana x402 payments: provide an SVM signer (and optional network). */
  solana?: { signer: ClientSvmSigner; network?: string };
  /** Kill-switch: freeze the agent after repeated blocks/anomalies in a window. */
  circuitBreaker?: CircuitBreakerConfig;
  /** Tuning for the behavioral Isolation Forest. */
  behavioral?: BehavioralOptions;
  /**
   * Rebuild policy windows, counterparty memory, behavioral baselines, and breaker
   * state from the audit log at construction (default true). Without it every
   * restart resets the agent to a cold start and a rolling cap like "max $20/day"
   * is not actually enforced. Set false for a throwaway or pure dry-run guard; such a
   * guard also ignores what other processes sharing the audit store have spent.
   */
  hydrate?: boolean;
  /**
   * How far back to replay when hydrating (default 30 days). Counterparty memory
   * and behavioral baselines use the whole span; spend windows only ever look at
   * the last day of it.
   */
  hydrateLookbackMs?: number;
}

/** What rehydration found, including any evidence the log was edited. */
export interface HydrationReport {
  /** Rows read from the audit store. */
  entries: number;
  /** Intact rows that record a successful settlement. */
  settled: number;
  /** Rows whose contents no longer match their recorded hash. */
  tampered: number;
  tamperedIds: string[];
}

/** Default rehydration horizon: enough history to train the forest, bounded. */
const DEFAULT_HYDRATE_LOOKBACK_MS = 30 * 86_400_000;

export interface ExecuteResult {
  executed: boolean;
  decision: PolicyDecision;
  settlement?: Settlement;
  reason?: string;
}

/**
 * The facilitator was handed a signed payment but never gave a definite answer, so
 * the money may have moved. The spend is counted and the attempt is audited. Do not
 * blindly retry: a retry signs a new authorization and can pay twice. Check
 * `settlement.nonce` on chain first.
 */
export class SettlementUnconfirmedError extends Error {
  constructor(
    readonly decision: PolicyDecision,
    readonly settlement: Settlement,
    cause: unknown,
  ) {
    super(
      `payment outcome unknown, it may have settled — do not retry blindly: ` +
        `${cause instanceof Error ? cause.message : String(cause)}`,
      { cause },
    );
    this.name = "SettlementUnconfirmedError";
  }
}

interface Spine {
  guardedClient: x402Client;
  plainClient: x402Client;
  facilitator: HTTPFacilitatorClient | FailoverFacilitatorClient;
}

export class AgentGuard {
  readonly agentId: string;
  private readonly wallet: IWalletAdapter;
  private readonly evaluator: PolicyEvaluator;
  private readonly behavioral: BehavioralScorer;
  private readonly intent: IntentReconciler;
  private readonly resources = new ResourceRegistry();
  private lastHydration?: HydrationReport;
  private readonly audit: AuditLogger;
  private readonly facilitatorUrl: string;
  private readonly facilitatorFallbackUrls?: string[];
  private readonly rpcUrl?: string;
  private readonly onEscalation?: GuardConfig["onEscalation"];
  private readonly _approvalQueue?: ApprovalQueue;
  private readonly solana?: GuardConfig["solana"];
  private readonly breaker?: CircuitBreaker;
  private spine?: Spine;
  /** Budget is held in the audit store, visible to every process of this agent. */
  private readonly shareBudget: boolean;
  /** Set while the audit log is known to be altered. Nothing is paid until accepted. */
  private integrityFault?: string;
  /** Entries already folded into the evaluator. */
  private readonly absorbed = new Set<string>();

  private constructor(policy: Policy, config: GuardConfig) {
    this.agentId = policy.agentId;
    this.wallet = config.wallet;
    this.evaluator = new PolicyEvaluator(policy);
    this.behavioral = new BehavioralScorer(policy.agentId, config.behavioral);
    this.intent = new IntentReconciler(resolveGuardLLMConfig(config));
    this.audit = new AuditLogger(config.auditStore ?? "sqlite", config.anchor, config.integrityDir);
    this.shareBudget = config.hydrate !== false && this.audit.sharesReservations;
    this.facilitatorUrl = config.facilitatorUrl ?? DEFAULT_TESTNET_FACILITATOR;
    this.facilitatorFallbackUrls = config.facilitatorFallbackUrls;
    this.rpcUrl = config.rpcUrl;
    this._approvalQueue = config.approvalQueue;
    this.onEscalation =
      config.onEscalation ??
      (config.approvalQueue
        ? (req, decision) => config.approvalQueue!.enqueue(req, decision)
        : config.escalationWebhook
          ? createWebhookEscalation(config.escalationWebhook)
          : undefined);
    this.solana = config.solana;
    this.breaker = config.circuitBreaker ? new CircuitBreaker(config.circuitBreaker) : undefined;
  }

  /** Async factory — compiles NL policy if needed, then rehydrates state. */
  static async create(config: GuardConfig): Promise<AgentGuard> {
    const policy: Policy =
      "naturalLanguage" in config.policy
        ? await compilePolicy(
            config.policy.naturalLanguage,
            config.policy.agentId,
            resolveGuardLLMConfig(config),
            config.policy.chain ?? config.wallet.chain,
          )
        : config.policy;
    const guard = new AgentGuard(policy, config);
    if (config.hydrate !== false) {
      await guard.hydrate(config.hydrateLookbackMs ?? DEFAULT_HYDRATE_LOOKBACK_MS);
    }
    // Setting both an interval and a committer key is an explicit request to anchor
    // unattended, so honour it rather than leaving intervalMs inert.
    if (config.anchor?.intervalMs && config.anchor.committerKey) {
      guard.auditLog.startAnchorScheduler(config.anchor.intervalMs);
    }
    return guard;
  }

  /**
   * Replay recorded history into the in-memory enforcement state.
   *
   * The audit log is already the system of record for every decision, so it is
   * also the source of truth for rebuilding derived state — no second store to
   * keep in sync. Settled payments feed the policy windows and the behavioral
   * baseline; every decision (settled or not) feeds the circuit breaker, which
   * counts blocks and escalations rather than settlements.
   *
   * Never fatal: a guard that cannot read history must still evaluate payments,
   * so a store failure degrades to a cold start rather than refusing to start.
   */
  async hydrate(lookbackMs = DEFAULT_HYDRATE_LOOKBACK_MS): Promise<HydrationReport | undefined> {
    try {
      // Reservations first: one resolved between the two reads then shows up in both
      // (and is counted once), rather than in neither.
      const held = await this.audit.reservations(this.agentId);
      const since = Date.now() - lookbackMs;
      const entries = await this.audit.listSince(this.agentId, since);
      this.integrityFault = await this.audit.verifyIntegrity(this.agentId, since);
      if (this.integrityFault) {
        console.warn(
          `agentctl: the audit log for ${this.agentId} was altered (${this.integrityFault}). ` +
            `Payments are blocked until it is reviewed and accepted: ` +
            `agentctl audit --agent ${this.agentId} --accept`,
        );
      }
      const { intact, tampered, settled } = this.absorb(entries);
      this.evaluator.setExternal(held);
      if (entries.length === 0) return { entries: 0, settled: 0, tampered: 0, tamperedIds: [] };

      // Baselines and payee bindings get intact rows only — an edited row must not be
      // allowed to shape what "normal" looks like, or to bind a payee to a resource.
      await this.behavioral.hydrate(settled);
      this.resources.hydrate(settled);
      this.breaker?.hydrate(intact);

      const report: HydrationReport = {
        entries: entries.length,
        settled: settled.length,
        tampered: tampered.length,
        tamperedIds: tampered.map((e) => e.id),
      };
      this.lastHydration = report;

      if (tampered.length > 0) {
        console.warn(
          `agentctl: ${tampered.length} audit ` +
            `${tampered.length === 1 ? "entry does not match its" : "entries do not match their"} ` +
            `recorded hash for ${this.agentId} — the log has been edited. ` +
            `Counting them against spend caps and excluding them from baselines. ` +
            `Ids: ${report.tamperedIds.slice(0, 5).join(", ")}` +
            `${tampered.length > 5 ? `, +${tampered.length - 5} more` : ""}`,
        );
      }
      return report;
    } catch (err) {
      // A guard that cannot read history must still evaluate payments.
      console.warn(
        `agentctl: could not rehydrate state for ${this.agentId}, starting cold — ` +
          `${err instanceof Error ? err.message : String(err)}`,
      );
      return undefined;
    }
  }

  /**
   * Fold recorded entries into the spend windows, once each.
   *
   * Never take a stored row at face value. The spend window is rebuilt from rows
   * that claim `settlement.success`, so an attacker with database write access and
   * no keys could flip today's settlements to false and have the daily budget
   * reset on the next restart — freeing the agent to spend the cap twice.
   */
  private absorb(entries: AuditEntry[]) {
    const intact: AuditEntry[] = [];
    const tampered: AuditEntry[] = [];
    for (const e of entries) {
      if (this.absorbed.has(e.id)) continue;
      this.absorbed.add(e.id);
      (recomputeEntryHash(e) === e.entryHash ? intact : tampered).push(e);
    }
    const settled = intact.filter((e) => e.settlement?.success);
    // Spend windows also count tampered rows, whatever they now claim. We cannot
    // recover what such a row really said, so the only safe direction is to assume
    // the money moved: a wrong cap that is too tight costs a declined payment, a
    // wrong cap that is too loose costs funds.
    // Unconfirmed settlements count for the same reason. Neither kind makes its
    // recipient a known counterparty.
    const unconfirmed = intact.filter((e) => e.settlement?.unconfirmed);
    this.evaluator.hydrate(settled, [...unconfirmed, ...tampered]);
    return { intact, tampered, settled };
  }

  /** What the last hydrate() found, including evidence the log was edited. */
  get hydrationReport(): HydrationReport | undefined {
    return this.lastHydration;
  }

  /** Audit log accessor (CLI / tests). */
  get auditLog(): AuditLogger {
    return this.audit;
  }

  /** Batch unanchored audit entries into a Merkle tree and commit on-chain. */
  async anchorAudit() {
    return this.audit.flush();
  }

  /**
   * Re-check locally-anchored batches against chain, releasing any whose root is
   * missing or different so the next anchorAudit() re-anchors them.
   *
   * Worth running on startup: a reorg or a crash between the commit landing and the
   * rows being tagged would otherwise leave entries marked anchored against a root
   * that does not exist, and nothing would ever retry them.
   */
  async reconcileAudit() {
    return this.audit.reconcile();
  }

  /** Stop unattended anchoring (started automatically when anchor.intervalMs is set). */
  stopAnchoring(): void {
    this.audit.stopAnchorScheduler();
  }

  /** Run one reconcile-then-flush cycle now, without waiting for the next tick. */
  async anchorNow() {
    return this.audit.anchorTick();
  }

  /** The agent's circuit breaker, if configured (state / counts / manual reset). */
  get circuitBreaker(): CircuitBreaker | undefined {
    return this.breaker;
  }

  /** Manually close the circuit breaker after human review. */
  resetCircuitBreaker(): void {
    this.breaker?.reset();
  }

  /** Known resource → payee bindings (inspection / operator UI). */
  get resourceRegistry(): ResourceRegistry {
    return this.resources;
  }

  /** The pending-approval queue, if configured (list / resolve escalated payments). */
  get approvalQueue(): ApprovalQueue | undefined {
    return this._approvalQueue;
  }

  /**
   * Evaluate a payment against all three layers WITHOUT executing.
   * Returns a decision; call execute() (or use guardedFetch) to proceed.
   */
  async evaluate(req: PaymentRequest): Promise<PolicyDecision> {
    return withSpan("agentctl.evaluate", paymentAttrs(req), async (span) => {
      if (this.breaker?.isOpen()) {
        const decision: PolicyDecision = {
          verdict: "block",
          riskScore: 1,
          checks: [
            {
              id: "circuit-breaker",
              passed: false,
              severity: "critical",
              message: "circuit breaker open — agent frozen after repeated failures",
            },
          ],
          reason: "Blocked: circuit breaker open (agent frozen; reset required)",
        };
        span.setAttributes(decisionAttrs(decision));
        return decision;
      }

      // Limits are rebuilt from the log, so with an altered log they mean nothing.
      if (this.integrityFault) {
        // Re-check first: an operator may have accepted the log since.
        this.integrityFault = await this.audit.verifyIntegrity(
          this.agentId,
          Date.now() - this.evaluator.horizonMs,
        );
      }
      if (this.integrityFault) {
        const decision = integrityBlock(this.integrityFault);
        span.setAttributes(decisionAttrs(decision));
        return decision;
      }

      // Validate the request at the boundary rather than letting it reach signing
      // (where it fails cryptically) or the rules (where it can pass invisibly):
      // a negative amount is below every spend cap and would aggregate to "allow",
      // and a malformed address matches no allowlist entry but is otherwise waved
      // through by a policy that has no allowlist. Fail closed, auditable.
      const invalid = validateRequest(req, this.agentId);
      if (invalid) {
        const decision: PolicyDecision = {
          verdict: "block",
          riskScore: 1,
          checks: [invalid],
          reason: `Blocked: ${invalid.message}`,
        };
        span.setAttributes(decisionAttrs(decision));
        return decision;
      }

      const { checks: policyChecks, escalate: policyEscalate } = await this.evaluator.evaluate(req);
      const { score, anomalyChecks } = await this.behavioral.score(req);
      // Deterministic and free, so unlike the LLM check it runs at every amount —
      // which is what gives sub-threshold micropayments any intent coverage at all.
      const bindingCheck = this.resources.check(req);
      const intentCheck = await this.intent.check(req);
      const checks: PolicyCheck[] = [...policyChecks, ...anomalyChecks, bindingCheck, intentCheck];

      const verdict = aggregateVerdict(checks, score, {
        anomalyThreshold: this.evaluator.anomalyThreshold,
        anomalyAction: this.evaluator.anomalyAction,
        policyEscalate,
      });

      const decision: PolicyDecision = {
        verdict,
        riskScore: score,
        checks,
        reason: buildReason(verdict, checks, score),
      };
      span.setAttributes(decisionAttrs(decision));
      return decision;
    });
  }

  /**
   * Evaluate, and if allowed, settle the payment programmatically via the x402
   * facilitator (no HTTP 402 required). Records to the audit log regardless.
   *
   * Throws {@link SettlementUnconfirmedError} if the facilitator call fails without
   * a definite answer.
   */
  async execute(req: PaymentRequest): Promise<ExecuteResult> {
    return withSpan("agentctl.execute", paymentAttrs(req), async (span) => {
      const { decision, reservation } = await this.runGuard(req);
      span.setAttributes(decisionAttrs(decision));
      if (!reservation) {
        await this.audit.record(req, decision);
        span.setAttribute("agentctl.executed", false);
        return {
          executed: false,
          decision,
          reason:
            decision.verdict === "block" ? "blocked by policy" : "escalation denied/timed out",
        };
      }

      let settle: () => ReturnType<Spine["facilitator"]["settle"]>;
      let nonce: Hex | undefined;
      try {
        const { plainClient, facilitator } = await this.ensureSpine();
        const paymentRequired = this.toPaymentRequired(req);
        const requirements = paymentRequired.accepts[0];
        if (!requirements) throw new Error("internal: no payment requirements built");

        const payload = await plainClient.createPaymentPayload(paymentRequired);
        // Never hand the facilitator an authorization that differs from what was approved.
        assertAuthorizationMatches(payload.payload, req);
        nonce = authorizationNonce(payload.payload);
        settle = () => facilitator.settle(payload, requirements);
      } catch (err) {
        // Nothing left this process, so the budget is safe to give back.
        await this.finalize({ req, decision, reservation });
        throw err;
      }

      let settleResp: Awaited<ReturnType<typeof settle>>;
      try {
        settleResp = await settle();
      } catch (err) {
        const settlement = this.unconfirmedSettlement(nonce);
        await this.finalize({ req, decision, reservation }, settlement);
        throw new SettlementUnconfirmedError(decision, settlement, err);
      }
      const settlement: Settlement = {
        txHash: settleResp.success ? (settleResp.transaction as Hex) : undefined,
        success: settleResp.success,
        facilitator: this.facilitatorUrl,
      };
      await this.finalize({ req, decision, reservation }, settlement);
      span.setAttribute("agentctl.executed", settlement.success);
      if (settlement.txHash) span.setAttribute("agentctl.tx_hash", settlement.txHash);
      return { executed: settlement.success, decision, settlement, reason: settleResp.errorReason };
    });
  }

  /**
   * Decide on a payment that something else will send (the Python bindings, a custom
   * settlement flow) and hold budget for it. If an `id` comes back the payment may
   * proceed, and its outcome must then be reported with
   * `auditLog.resolveReservation(id, settlement)`. Until it is, it counts as spent.
   *
   * `approval` is a person's answer to an earlier "escalate". Without one, an
   * escalation is returned unrecorded so the caller can go and ask.
   */
  async reservePayment(
    req: PaymentRequest,
    approval?: boolean,
  ): Promise<{ decision: PolicyDecision; id?: string }> {
    if (!this.shareBudget) {
      throw new Error("reservePayment needs an audit store with reservations, and hydrate on");
    }
    let undecided = false;
    const { decision, reservation } = await this.runGuard(req, async () => {
      undecided = approval === undefined;
      return approval === true;
    });
    if (reservation && approval !== false) return { decision, id: reservation.id };
    // Refused, or a person said no to something that has since become allowable.
    if (reservation) await this.finalize({ req, decision, reservation });
    else if (!undecided) await this.audit.record(req, decision);
    return { decision };
  }

  /**
   * Returns a drop-in `fetch` that routes every x402 payment through the guard.
   * The library handles the 402 → sign → settle → retry loop; agentctl injects
   * the policy decision (before signing) and audit recording (after settle).
   */
  async guardedFetch(opts: GuardedFetchOptions = {}): Promise<typeof fetch> {
    const { guardedClient } = await this.ensureSpine();
    const baseFetch = opts.fetch ?? fetch;
    const wrapped = wrapFetchWithPayment(baseFetch, guardedClient);

    return (async (
      input: Parameters<typeof fetch>[0],
      init?: Parameters<typeof fetch>[1],
    ): Promise<Response> => {
      const intent = headerValue(init?.headers, "x-agent-intent");
      const resourceUrl =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const store: IntentStore = { intent, resourceUrl, pending: [] };

      return intentStore.run(store, async () => {
        try {
          return await wrapped(input, init);
        } catch (err) {
          // A guard abort surfaces as a throw from wrapFetchWithPayment.
          if (store.refused) {
            return new Response(
              JSON.stringify({
                error: "Payment blocked by agentctl",
                reason: store.refused.reason,
                decision: store.refused,
              }),
              { status: 403, headers: { "content-type": "application/json" } },
            );
          }
          throw err;
        } finally {
          // Approved payments the response hook never saw: signing failed, or the
          // connection dropped after the server may have received the signature.
          for (const p of store.pending.splice(0)) {
            await this.finalize(p, p.signed ? this.unconfirmedSettlement(p.nonce) : undefined);
          }
        }
      });
    }) as typeof fetch;
  }

  // ─── internals ─────────────────────────────────────────────────────────────

  /** Decide on a real payment. A returned reservation means it may proceed. */
  private async runGuard(
    req: PaymentRequest,
    onEscalation = this.onEscalation,
  ): Promise<{ decision: PolicyDecision; reservation?: Reservation }> {
    const decision = await this.evaluate(req);
    // An allowed payment reserves before the breaker hears about it, so that losing
    // the race for the last of the budget is recorded as the block it is.
    const outcome = decision.verdict === "allow" ? await this.reserve(req, decision) : { decision };
    // Feed real payment attempts to the breaker (dry-run evaluate() does not record).
    const anomaly = decision.checks.some((c) => !c.passed && c.id.startsWith("behavioral-"));
    this.breaker?.record(outcome.decision.verdict, anomaly);
    if (decision.verdict !== "escalate") return outcome;

    const approved = onEscalation ? await onEscalation(req, decision) : false;
    if (!approved) return { decision };
    // Approval can take minutes; the budget may be gone. A person can approve an
    // escalation, not a payment over the hard cap.
    const late = await this.reserve(req, decision);
    if (!late.reservation) this.breaker?.record("block", false);
    return late;
  }

  /**
   * Hold budget for an approved payment, or turn the decision into a block. Throws if
   * the store cannot be reached: without it the budget is unknown, so nothing is paid.
   */
  private async reserve(
    req: PaymentRequest,
    decision: PolicyDecision,
  ): Promise<{ decision: PolicyDecision; reservation?: Reservation }> {
    const id = randomUUID();
    let res: ReserveResult | undefined;
    if (this.shareBudget) {
      const timestamp = Date.now();
      try {
        await this.audit.reserve(
          { id, timestamp, agentId: this.agentId, request: req, decision },
          timestamp - this.evaluator.horizonMs,
          (state) => {
            this.integrityFault = state.fault;
            if (state.fault) return false;
            this.absorb(state.entries);
            this.evaluator.setExternal(state.reservations);
            res = this.evaluator.reserve(req, id);
            return res.ok;
          },
        );
      } catch (err) {
        if (res?.ok) res.reservation.release();
        throw err;
      }
    }
    if (this.integrityFault) return { decision: integrityBlock(this.integrityFault) };
    res ??= this.evaluator.reserve(req, id);
    if (res.ok) return { decision, reservation: res.reservation };
    const ids = new Set(res.failed.map((c) => c.id));
    const checks = [...decision.checks.filter((c) => !ids.has(c.id)), ...res.failed];
    return {
      decision: {
        ...decision,
        verdict: "block",
        checks,
        reason: buildReason("block", checks, decision.riskScore),
      },
    };
  }

  /**
   * Resolve an approved payment's budget and write its audit entry. Every approved
   * payment must end here exactly once. State moves before the write, so a failing
   * audit store cannot also lose the spend.
   */
  private async finalize(p: PendingPayment, settlement?: Settlement): Promise<void> {
    if (settlement?.success) {
      p.reservation?.commit();
      await this.behavioral.observe(p.req);
      this.resources.bind(p.req.resourceUrl, p.req.recipient);
    } else if (settlement?.unconfirmed) {
      p.reservation?.hold();
    } else {
      p.reservation?.release();
    }
    await this.audit.record(p.req, p.decision, settlement, p.reservation?.id);
  }

  /** The nonce lets an operator look the authorization up on chain. */
  private unconfirmedSettlement(nonce?: Hex): Settlement {
    return { success: false, unconfirmed: true, nonce, facilitator: this.facilitatorUrl };
  }

  private async ensureSpine(): Promise<Spine> {
    if (this.spine) return this.spine;
    const account = await this.wallet.getSigner();
    const publicClient = makePublicClientFor(this.wallet.chain, this.rpcUrl);
    const signer = toClientEvmSigner(account, publicClient);
    const facilitator =
      this.facilitatorFallbackUrls && this.facilitatorFallbackUrls.length > 0
        ? FailoverFacilitatorClient.fromUrls([this.facilitatorUrl, ...this.facilitatorFallbackUrls])
        : new HTTPFacilitatorClient({ url: this.facilitatorUrl });
    const network = this.wallet.chain as `${string}:${string}`;

    const guardedClient = new x402Client()
      .register(network, new ExactEvmScheme(signer))
      .onBeforePaymentCreation(async (ctx) => {
        const store = intentStore.getStore();
        const req = requirementsToPaymentRequest(ctx.selectedRequirements, this.agentId, store);
        const { decision, reservation } = await this.runGuard(req);
        if (!reservation) {
          // Record HERE, not in onPaymentResponse: aborting makes the x402 client
          // throw, so the response hook never fires and a blocked payment — the
          // exact event the audit trail exists to capture — would go unrecorded.
          if (store) store.refused = decision;
          await this.audit.record(req, decision);
          return { abort: true, reason: decision.reason };
        }
        store?.pending.push({ req, decision, reservation });
        return;
      })
      .onAfterPaymentCreation(async (ctx) => {
        // Verify what was actually signed against what the guard approved. This hook
        // cannot return an abort, but it runs inside the client's try block — throwing
        // surfaces as a payment-creation failure, which is the correct fail-closed stop.
        const pending = intentStore.getStore()?.pending.at(-1);
        if (pending) {
          assertAuthorizationMatches(ctx.paymentPayload.payload, pending.req);
          pending.signed = true;
          pending.nonce = authorizationNonce(ctx.paymentPayload.payload);
        }
      })
      .onPaymentResponse(async (ctx) => {
        const pending = intentStore.getStore()?.pending.pop();
        if (!pending) return;
        // Only a success is taken at its word. The resource server holds a signature
        // it can still redeem, so "it failed" (or silence) from that server must not
        // free up budget: a dishonest one could collect many payments past the cap.
        const settlement: Settlement = ctx.settleResponse?.success
          ? {
              txHash: ctx.settleResponse.transaction as Hex,
              success: true,
              facilitator: this.facilitatorUrl,
            }
          : this.unconfirmedSettlement(pending.nonce);
        await this.finalize(pending, settlement);
      });

    const plainClient = new x402Client().register(network, new ExactEvmScheme(signer));

    if (this.solana) {
      const svmNetwork = this.solana.network ?? SOLANA_MAINNET_CAIP2;
      registerSvmScheme(guardedClient, this.solana.signer, svmNetwork);
      registerSvmScheme(plainClient, this.solana.signer, svmNetwork);
    }

    this.spine = { guardedClient, plainClient, facilitator };
    return this.spine;
  }

  private toPaymentRequired(req: PaymentRequest): PaymentRequired {
    const chain = getChain(req.chain);
    const requirements: PaymentRequirements = {
      scheme: "exact",
      network: req.chain as `${string}:${string}`,
      asset: req.token,
      amount: req.amount.toString(),
      payTo: req.recipient,
      maxTimeoutSeconds: 3600,
      extra: { name: chain.usdcDomain.name, version: chain.usdcDomain.version },
    };
    return {
      x402Version: 2,
      resource: { url: req.resourceUrl ?? `agentctl://manual/${req.agentId}` },
      accepts: [requirements],
    };
  }
}

/**
 * Why an address is unacceptable, or null if it is fine.
 *
 * A mixed-case address is held to its EIP-55 checksum — that is precisely what the
 * checksum exists to catch, and a payment to a corrupted address is unrecoverable.
 * All-lowercase addresses (the common unchecksummed convention) are accepted.
 */
function addressProblem(value: string): string | null {
  if (!isAddress(value, { strict: false })) return "is not a valid address";
  if (!isAddress(value)) return "has an invalid EIP-55 checksum (corrupted or mistyped?)";
  return null;
}

function integrityBlock(fault: string): PolicyDecision {
  return {
    verdict: "block",
    riskScore: 1,
    checks: [
      {
        id: "audit-integrity",
        passed: false,
        severity: "critical",
        message: `audit log was altered: ${fault}`,
      },
    ],
    reason: `Blocked: audit log was altered (${fault}); an operator must review and accept it`,
  };
}

/** Boundary validation: returns a failing check, or null when the request is well-formed. */
function validateRequest(req: PaymentRequest, agentId: string): PolicyCheck | null {
  const bad = (id: string, message: string): PolicyCheck => ({
    id,
    passed: false,
    severity: "critical",
    message,
  });
  // Budgets and history are kept per agent; a payment logged under another id would
  // never count against this one.
  if (req.agentId !== agentId) {
    return bad("agent-mismatch", `request is for agent ${req.agentId}, this guard is ${agentId}`);
  }
  if (req.amount <= 0n) {
    return bad("invalid-amount", `payment amount must be positive (got ${req.amount})`);
  }
  // Solana addresses are base58, not hex — only apply the EVM check on EVM chains.
  if (req.chain.startsWith("eip155:")) {
    for (const [field, value] of [
      ["recipient", req.recipient],
      ["token", req.token],
    ] as const) {
      const problem = addressProblem(value);
      if (problem) return bad(`invalid-${field}`, `${field} ${problem} (got ${value})`);
    }
  }
  if (!/^[a-z0-9-]{3,8}:[a-zA-Z0-9._-]{1,32}$/.test(req.chain)) {
    return bad("invalid-chain", `chain is not a valid CAIP-2 id (got ${req.chain})`);
  }
  return null;
}

/**
 * Aggregate the three layers into a verdict. Policy/intent criticals (allowlist,
 * spend-cap, intent mismatch) always hard-block; behavioral anomalies — including a
 * critical amount spike — are routed through anomalyAction so an operator who chose
 * "escalate" gets an escalation, not a silent hard block.
 */
export function aggregateVerdict(
  checks: PolicyCheck[],
  score: number,
  opts: { anomalyThreshold: number; anomalyAction: "block" | "escalate"; policyEscalate: boolean },
): Verdict {
  const hardCritical = checks.some(
    (c) => !c.passed && c.severity === "critical" && !c.id.startsWith("behavioral-"),
  );
  const behavioralCritical = checks.some(
    (c) => !c.passed && c.severity === "critical" && c.id.startsWith("behavioral-"),
  );
  const anomalyTriggered = score >= opts.anomalyThreshold || behavioralCritical;

  if (hardCritical || (anomalyTriggered && opts.anomalyAction === "block")) return "block";
  if (opts.policyEscalate || (anomalyTriggered && opts.anomalyAction === "escalate")) {
    return "escalate";
  }
  return "allow";
}

/** `llm` (if set) takes precedence; `llmApiKey` is a back-compat shortcut for Anthropic. */
function resolveGuardLLMConfig(config: GuardConfig): LLMConfig {
  return config.llm ?? (config.llmApiKey ? { apiKey: config.llmApiKey } : {});
}

function buildReason(verdict: Verdict, checks: PolicyCheck[], score: number): string {
  const risk = `risk ${score.toFixed(2)}`;
  if (verdict === "allow") return `Allowed (${risk})`;
  const failed = checks
    .filter((c) => !c.passed)
    .map((c) => c.message)
    .join("; ");
  const verb = verdict === "block" ? "Blocked" : "Escalated";
  return failed ? `${verb} (${risk}): ${failed}` : `${verb} (${risk})`;
}

/** Convenience factory. */
export async function createGuard(config: GuardConfig): Promise<AgentGuard> {
  return AgentGuard.create(config);
}

// ─── Re-exports for SDK + CLI consumers ──────────────────────────────────────
export { ViemAdapter } from "./adapters/viem.js";
export { CdpAdapter } from "./adapters/cdp.js";
export { CircleAdapter } from "./adapters/circle.js";
export { PrivyAdapter } from "./adapters/privy.js";
export { createRemoteSignerAccount, eip712ToJson } from "./adapters/remote-signer.js";
export type { CircleAdapterConfig } from "./adapters/circle.js";
export type { PrivyAdapterConfig } from "./adapters/privy.js";
export { compilePolicy, compilePolicyObject } from "./policy/compiler.js";
export { callLLM, resolveLLMConfig } from "./llm/client.js";
export type { LLMConfig, LLMProvider, LLMCallParams } from "./llm/client.js";
export { ResourceRegistry } from "./intent/registry.js";
export { PolicyEvaluator } from "./policy/evaluator.js";
export { BehavioralScorer } from "./behavioral/isolation.js";
export type { BehavioralOptions, BehavioralResult } from "./behavioral/isolation.js";
export { IsolationForest } from "./behavioral/forest.js";
export type { ForestOptions } from "./behavioral/forest.js";
export { policyToJSON, policyFromJSON } from "./policy/serde.js";
export { simulatePolicy } from "./policy/simulate.js";
export type { SimulationResult, SimulationEntry } from "./policy/simulate.js";
export { CircuitBreaker } from "./circuit-breaker.js";
export type { CircuitBreakerConfig, CircuitState } from "./circuit-breaker.js";
export { report } from "./analytics.js";
export type { AnalyticsReport, CounterpartyStat } from "./analytics.js";
export { ApprovalQueue } from "./approval-queue.js";
export type { PendingApproval, ApprovalQueueOptions } from "./approval-queue.js";
export { wrapPaymentTool, toPaymentRequest } from "./integrations.js";
export type { PaymentToolInput, BlockedToolResult } from "./integrations.js";
export {
  signWebhook,
  verifyWebhook,
  createWebhookEscalation,
  SIGNATURE_HEADER,
  TIMESTAMP_HEADER,
  DEFAULT_SIGNATURE_TOLERANCE_SECONDS,
} from "./escalation/webhook.js";
export type {
  WebhookEscalationOptions,
  EscalationEvent,
  EscalationResponseBody,
  VerifyWebhookOptions,
} from "./escalation/webhook.js";
export { AuditLogger, hashEntry, recomputeEntryHash } from "./audit/logger.js";
export type { AnchorConfig, FlushResult, EntryProof, ReconcileResult } from "./audit/logger.js";
export { SqliteAuditStore } from "./audit/store.js";
export type { AuditStore, PaymentReservation, SpendState, StoredEntry } from "./audit/store.js";
export { PostgresAuditStore } from "./audit/postgres-store.js";
export { MerkleAuditBatch, entryToLeaf, LEAF_TYPES } from "./audit/merkle.js";
export type { LeafContext, LeafTuple } from "./audit/merkle.js";
export { AuditAnchorClient, AUDIT_ANCHOR_ABI, ZERO_ROOT } from "./audit/anchor.js";
export type { AnchorClientConfig, CommitResult, LeafFields, OnChainBatch } from "./audit/anchor.js";
export {
  signEIP3009Authorization,
  inspectAuthorization,
  randomNonce,
  InFlightNonceTracker,
} from "./x402/eip3009.js";
export {
  signPermit2Authorization,
  inspectPermit2Authorization,
  permit2ApprovalNeeded,
  buildPermit2Approval,
} from "./x402/permit2.js";
export { assertAuthorizationMatches, AuthorizationMismatchError } from "./x402/inspect.js";
export { FailoverFacilitatorClient } from "./x402/facilitator.js";
export { registerSvmScheme } from "./x402/svm.js";
export type { ClientSvmSigner } from "./x402/svm.js";
export {
  SOLANA_MAINNET_CAIP2,
  SOLANA_DEVNET_CAIP2,
  SOLANA_TESTNET_CAIP2,
  SOLANA_USDC_MAINNET,
  SOLANA_USDC_DEVNET,
  SOLANA_NETWORKS,
  isSolanaNetwork,
  getSolanaUsdc,
  validateSvmAddress,
} from "./solana.js";
export { getTracer, withSpan, paymentAttrs, decisionAttrs } from "./tracing.js";
export type { SpanAttrs } from "./tracing.js";
export {
  CHAINS,
  DEFAULT_TESTNET_FACILITATOR,
  USDC_DECIMALS,
  EIP3009_TOKENS,
  getChain,
  recommendedAuthMethod,
} from "./constants.js";
export type {
  SignedAuthorization,
  SignedPermit2Authorization,
  Permit2Authorization,
  AuthMethod,
} from "./types.js";

export type {
  PaymentRequest,
  PolicyDecision,
  PolicyCheck,
  Policy,
  PolicyRule,
  IWalletAdapter,
  Settlement,
  AuditEntry,
  Verdict,
} from "./types.js";
