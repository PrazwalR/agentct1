import { randomUUID } from "node:crypto";
import type { Hex } from "viem";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import type { PaymentRequired, PaymentRequirements } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm";
import { FailoverFacilitatorClient } from "./x402/facilitator.js";

import type {
  AuditEntry,
  IWalletAdapter,
  PaymentRequest,
  Policy,
  PolicyCheck,
  PolicyDecision,
  Settlement,
} from "./types.js";
import {
  aggregateVerdict,
  blockedBy,
  breakerBlock,
  buildReason,
  integrityBlock,
  overrule,
  snapshotRequest,
  validateRequest,
  validityProblem,
} from "./decision.js";
import { CHAINS, DEFAULT_TESTNET_FACILITATOR, getChain } from "./constants.js";
import { errorText } from "./errors.js";
import { assertAuthorizationMatches, authorizationNonce } from "./x402/inspect.js";
import { PolicyEvaluator, type Reservation } from "./policy/evaluator.js";
import { compilePolicy } from "./policy/compiler.js";
import { parsePolicy } from "./policy/schema.js";
import { BehavioralScorer, type BehavioralOptions } from "./behavioral/isolation.js";
import { IntentReconciler } from "./intent/reconcile.js";
import { ResourceRegistry } from "./intent/registry.js";
import { AuditLogger, recomputeEntryHash, type AnchorConfig } from "./audit/logger.js";
import type { AuditStore } from "./audit/store.js";
import {
  type GuardedFetchOptions,
  type IntentStore,
  type PendingPayment,
  followPayee,
  intentStore,
  requirementsToPaymentRequest,
  statedIntent,
  transactionId,
} from "./x402/interceptor.js";
import { type WebhookEscalationOptions, createWebhookEscalation } from "./escalation/webhook.js";
import { decisionAttrs, paymentAttrs, withSpan } from "./tracing.js";
import { type ClientSvmSigner, registerSvmScheme } from "./x402/svm.js";
import { SOLANA_MAINNET_CAIP2 } from "./solana.js";
import { CircuitBreaker, type CircuitBreakerConfig, isAnomaly } from "./circuit-breaker.js";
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
   *  local, zero-API-key option (needs `ollama serve` running). Overrides llmApiKey if both set.
   *  Left out, an ANTHROPIC_API_KEY or OLLAMA_BASE_URL in the environment is used; pass
   *  false to send nothing to any model. */
  llm?: LLMConfig | false;
  /** Skip the LLM intent check below this many USDC units (default $1). */
  intentCheckMinAmount?: bigint;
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
  /** x402 facilitator URL for execute(). Required on mainnet; testnets have a default. */
  facilitatorUrl?: string;
  /** Fallback facilitator URLs, tried in order if the primary throws. */
  facilitatorFallbackUrls?: string[];
  /**
   * Longest time a signed payment may stay valid (default 3600 s). A server asking for
   * more is refused: it could hold the signature and cash it in much later.
   */
  maxAuthorizationValiditySeconds?: number;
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

/** Default for GuardConfig.maxAuthorizationValiditySeconds. */
const DEFAULT_MAX_VALIDITY_SECONDS = 3600;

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
      `payment outcome unknown, it may have settled — do not retry blindly: ` + errorText(cause),
      { cause },
    );
    this.name = "SettlementUnconfirmedError";
  }
}

/**
 * The payment WENT THROUGH, but writing it to the audit log failed. Do not retry the
 * payment. Its reservation is still in the log and keeps counting as spent; once the
 * store works again, record the outcome with
 * `auditLog.resolveReservation(reservationId, settlement)`.
 */
export class PaymentNotRecordedError extends Error {
  constructor(
    readonly decision: PolicyDecision,
    readonly settlement: Settlement,
    readonly reservationId: string,
    cause: unknown,
  ) {
    super(`payment settled but could not be recorded — do not retry it: ${errorText(cause)}`, {
      cause,
    });
    this.name = "PaymentNotRecordedError";
  }
}

/** A decision on a real payment. Only with a reservation may the payment proceed. */
interface Admission {
  decision: PolicyDecision;
  reservation?: Reservation;
}

interface Spine {
  guardedClient: x402Client;
  plainClient: x402Client;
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
  private readonly facilitatorUrl?: string;
  private readonly facilitatorFallbackUrls: string[];
  private readonly maxValiditySeconds: number;
  private readonly onEscalation?: GuardConfig["onEscalation"];
  private readonly _approvalQueue?: ApprovalQueue;
  private readonly solana?: GuardConfig["solana"];
  private readonly breaker?: CircuitBreaker;
  private spine?: Spine;
  /** Budget is held in the audit store, visible to every process of this agent. */
  private readonly shareBudget: boolean;
  /** Set while the audit log is known to be altered. Nothing is paid until accepted. */
  private integrityFault?: string;
  /**
   * How far back the log must be checked again before anything is paid. Set while a
   * fault stands, or when the check at startup could not be made.
   */
  private recheckFrom?: number;
  /** Entries this guard already knows: its own, and those it has read. */
  private readonly absorbed = new Set<string>();

  private constructor(unchecked: Policy, config: GuardConfig) {
    const policy = parsePolicy(unchecked);
    this.agentId = policy.agentId;
    this.wallet = config.wallet;
    this.evaluator = new PolicyEvaluator(policy);
    this.behavioral = new BehavioralScorer(policy.agentId, config.behavioral);
    this.intent = new IntentReconciler(guardLLM(config), config.intentCheckMinAmount);
    this.audit = new AuditLogger(config.auditStore ?? "sqlite", config.anchor, config.integrityDir);
    this.shareBudget = config.hydrate !== false && this.audit.sharesReservations;
    this.facilitatorUrl = config.facilitatorUrl;
    this.facilitatorFallbackUrls = config.facilitatorFallbackUrls ?? [];
    this.maxValiditySeconds =
      config.maxAuthorizationValiditySeconds ?? DEFAULT_MAX_VALIDITY_SECONDS;
    if (!(this.maxValiditySeconds > 0)) {
      throw new RangeError("maxAuthorizationValiditySeconds must be positive");
    }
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
            guardLLM(config) || undefined,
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
   *
   * May be called again: entries already known are not counted twice.
   */
  async hydrate(lookbackMs = DEFAULT_HYDRATE_LOOKBACK_MS): Promise<HydrationReport | undefined> {
    const since = Date.now() - lookbackMs;
    // Before reading any row: an altered one may not even parse. And apart from reading
    // them, so that a busy database at startup does not also cost us the history.
    this.recheckFrom = since;
    await this.checkIntegrity();
    try {
      // Reservations first: one resolved between the two reads then shows up in both
      // (and is counted once), rather than in neither.
      const held = await this.audit.reservations(this.agentId);
      const { intact, tampered, settled } = this.absorb(
        await this.audit.listSince(this.agentId, since),
      );
      this.evaluator.setExternal(held);
      // Baselines get intact rows only — an edited row must not be allowed to shape what
      // "normal" looks like.
      await this.behavioral.hydrate(settled);

      const report: HydrationReport = {
        entries: intact.length + tampered.length,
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
          errorText(err),
      );
      return undefined;
    }
  }

  /**
   * Bring the limits up to date with what other processes have spent, so that a dry run
   * answers from the current state. Real payments do this themselves, under a lock.
   */
  async refresh(): Promise<void> {
    if (!this.shareBudget) return;
    const since = Date.now() - this.evaluator.horizonMs;
    this.recheckFrom = Math.min(this.recheckFrom ?? since, since);
    await this.checkIntegrity();
    const held = await this.audit.reservations(this.agentId);
    this.absorb(await this.audit.listSince(this.agentId, since));
    this.evaluator.setExternal(held);
  }

  /**
   * Check the log as far back as is still owed. A fault found over a long period must not
   * be cleared by looking at a shorter one, which may no longer contain it.
   */
  private async checkIntegrity(): Promise<void> {
    if (this.recheckFrom === undefined) return;
    const known = this.integrityFault;
    try {
      this.integrityFault = await this.audit.verifyIntegrity(this.agentId, this.recheckFrom);
    } catch (err) {
      // Not knowing is not a fault: a real payment checks again under the lock, and is
      // refused if that fails too. The long check stays owed.
      console.warn(`agentctl: could not check the log of ${this.agentId}: ${errorText(err)}`);
      return;
    }
    if (!this.integrityFault) this.recheckFrom = undefined;
    else if (!known) this.warnAltered(this.integrityFault);
  }

  private warnAltered(fault: string): void {
    console.warn(
      `agentctl: the audit log for ${this.agentId} was altered (${fault}). ` +
        `Payments are blocked until it is reviewed and accepted: ` +
        `agentctl audit --agent ${this.agentId} --accept`,
    );
  }

  /**
   * Fold entries this guard has not seen into its state, once each: spend windows, payee
   * bindings and the breaker. (Not the behavioral baseline, which has to be fed in order
   * of time and so only learns from other processes at startup.)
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
    const spent = new Set([...settled, ...unconfirmed, ...tampered]);
    const own = this.evaluator.closeReported(
      new Map(
        [...intact, ...tampered].map((e) => [e.id, { spent: spent.has(e), at: e.timestamp }]),
      ),
    );
    this.evaluator.hydrate(settled, [...unconfirmed, ...tampered]);
    // An edited row must not bind a payee to a resource either.
    this.resources.hydrate(settled);
    // The breaker heard about our own payments when they were decided.
    this.breaker?.hydrate(intact.filter((e) => !own.has(e.id)));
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
  async evaluate(request: PaymentRequest): Promise<PolicyDecision> {
    const req = snapshotRequest(request);
    return withSpan("agentctl.evaluate", paymentAttrs(req), async (span) => {
      const decision = await this.decide(req);
      span.setAttributes(decisionAttrs(decision));
      return decision;
    });
  }

  private async decide(req: PaymentRequest): Promise<PolicyDecision> {
    if (this.breaker?.isOpen()) return breakerBlock();

    // Limits are rebuilt from the log, so with an altered log they mean nothing. Check
    // again first: an operator may have accepted the log since.
    await this.checkIntegrity();
    if (this.integrityFault) return integrityBlock(this.integrityFault);

    // Validate the request at the boundary rather than letting it reach signing
    // (where it fails cryptically) or the rules (where it can pass invisibly):
    // a negative amount is below every spend cap and would aggregate to "allow",
    // and a malformed address matches no allowlist entry but is otherwise waved
    // through by a policy that has no allowlist. Fail closed, auditable.
    const invalid = validateRequest(req, this.agentId);
    if (invalid) return blockedBy(invalid);

    const rules = await this.evaluator.evaluate(req);
    const { score, anomalyChecks } = await this.behavioral.score(req);
    // Deterministic and free, so unlike the LLM check it runs at every amount —
    // which is what gives sub-threshold micropayments any intent coverage at all.
    const binding = this.resources.check(req);
    const intent = await this.intent.check(req);
    const checks: PolicyCheck[] = [...rules.checks, ...anomalyChecks, binding, intent.check];

    const verdict = aggregateVerdict(checks, score, {
      anomalyThreshold: this.evaluator.anomalyThreshold,
      anomalyAction: this.evaluator.anomalyAction,
      policyEscalate: rules.escalate || intent.escalate,
    });
    return { verdict, riskScore: score, checks, reason: buildReason(verdict, checks, score) };
  }

  /**
   * Evaluate, and if allowed, settle the payment programmatically via the x402
   * facilitator (no HTTP 402 required). Records to the audit log regardless.
   *
   * If the facilitator says the payment failed, `executed` is false but the settlement is
   * `unconfirmed` and counts as spent: the signature was handed out and stays valid until
   * it expires, whatever the facilitator says about it.
   *
   * Throws {@link SettlementUnconfirmedError} if the facilitator gives no answer, and
   * {@link PaymentNotRecordedError} if the payment settled but the log could not be
   * written. Neither may be retried blindly.
   */
  async execute(request: PaymentRequest): Promise<ExecuteResult> {
    const req = snapshotRequest(request);
    return withSpan("agentctl.execute", paymentAttrs(req), async (span) => {
      const facilitator = this.facilitator();
      const { decision, reservation } = await this.runGuard(req);
      span.setAttributes(decisionAttrs(decision));
      if (!reservation) {
        await this.recordRefusal(req, decision);
        span.setAttribute("agentctl.executed", false);
        return {
          executed: false,
          decision,
          reason:
            decision.verdict === "block" ? "blocked by policy" : "escalation denied/timed out",
        };
      }
      const pending: PendingPayment = { req, decision, reservation };

      let settle: () => ReturnType<FailoverFacilitatorClient["settle"]>;
      let nonce: Hex | undefined;
      try {
        const { plainClient } = await this.ensureSpine();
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
        await this.finalizeOrWarn(pending);
        throw err;
      }

      let answer: Awaited<ReturnType<typeof settle>>;
      try {
        answer = await settle();
      } catch (err) {
        const settlement: Settlement = { success: false, unconfirmed: true, nonce };
        await this.finalizeOrWarn(pending, settlement);
        throw new SettlementUnconfirmedError(decision, settlement, err);
      }

      const settlement: Settlement = answer.success
        ? {
            success: true,
            txHash: transactionId(answer.transaction),
            facilitator: answer.facilitator,
          }
        : { success: false, unconfirmed: true, nonce, facilitator: answer.facilitator };
      const unrecorded = await this.finalizeOrWarn(pending, settlement);
      if (unrecorded && settlement.success) {
        throw new PaymentNotRecordedError(decision, settlement, reservation.id, unrecorded);
      }
      if (unrecorded) throw new SettlementUnconfirmedError(decision, settlement, unrecorded);

      span.setAttribute("agentctl.executed", settlement.success);
      if (settlement.txHash) span.setAttribute("agentctl.tx_hash", settlement.txHash);
      return {
        executed: settlement.success,
        decision,
        settlement,
        reason: settlement.success
          ? undefined
          : `facilitator refused: ${answer.errorReason ?? "no reason given"} (still counts as spent)`,
      };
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
   *
   * `id` is the reservation's id, if the caller wants to choose it: one that is cut off
   * before it hears back can then still report the outcome. It must be unique.
   */
  async reservePayment(
    request: PaymentRequest,
    approval?: boolean,
    id?: string,
  ): Promise<{ decision: PolicyDecision; id?: string }> {
    if (!this.shareBudget) {
      throw new Error("reservePayment needs an audit store with reservations, and hydrate on");
    }
    const req = snapshotRequest(request);
    let undecided = false;
    const ask = async (): Promise<boolean> => {
      undecided = approval === undefined;
      return approval === true;
    };
    const { decision, reservation } = await this.runGuard(req, ask, id);
    if (reservation && approval !== false) {
      reservation.handOver();
      return { decision, id: reservation.id };
    }
    // Refused, or a person said no to something that has since become allowable.
    if (reservation) await this.finalize({ req, decision, reservation });
    else if (!undecided) await this.recordRefusal(req, decision);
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
    return (async (
      input: Parameters<typeof fetch>[0],
      init?: Parameters<typeof fetch>[1],
    ): Promise<Response> => {
      const resourceUrl =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const store: IntentStore = { intent: statedIntent(input, init), resourceUrl, pending: [] };
      const wrapped = wrapFetchWithPayment(followPayee(baseFetch, store), guardedClient);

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
            await this.finalizeOrWarn(
              p,
              p.signed ? { success: false, unconfirmed: true, nonce: p.nonce } : undefined,
            );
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
    id: string = randomUUID(),
  ): Promise<Admission> {
    await this.refreshIfOverLimit(req);
    const decision = await this.evaluate(req);
    // An allowed payment reserves before the breaker hears about it, so that losing
    // the race for the last of the budget is recorded as the block it is.
    const outcome =
      decision.verdict === "allow" ? await this.reserve(req, decision, id) : { decision };
    // Feed real payment attempts to the breaker (dry-run evaluate() does not record).
    this.breaker?.record(outcome.decision.verdict, isAnomaly(decision));
    if (decision.verdict !== "escalate") return outcome;

    if (!(await this.approved(req, decision, onEscalation))) return { decision };
    // Approval can take minutes; the budget may be gone. A person can approve an
    // escalation, not a payment over the hard cap.
    const late = await this.reserve(req, decision, id);
    if (!late.reservation) this.breaker?.record("block", false);
    return late;
  }

  /**
   * Read the log again before refusing a payment over a limit: another process may have
   * given budget back since. One within the limits needs no look here, because reserve()
   * takes one under the lock.
   */
  private async refreshIfOverLimit(req: PaymentRequest): Promise<void> {
    if (!this.shareBudget || validateRequest(req, this.agentId)) return;
    const { checks } = await this.evaluator.evaluate(req);
    if (!checks.some((c) => !c.passed && /^(spend-cap|rate-limit)/.test(c.id))) return;
    try {
      await this.refresh();
    } catch (err) {
      console.warn(`agentctl: refusing on what was last known: ${errorText(err)}`);
    }
  }

  /** Ask for approval. No handler, or one that fails, means no. */
  private async approved(
    req: PaymentRequest,
    decision: PolicyDecision,
    ask: GuardConfig["onEscalation"],
  ): Promise<boolean> {
    if (!ask) return false;
    try {
      return (await ask(req, decision)) === true;
    } catch (err) {
      console.warn(`agentctl: the escalation handler failed, payment denied: ${errorText(err)}`);
      return false;
    }
  }

  /**
   * Hold budget for an approved payment, or turn the decision into a block. Throws if
   * the store cannot be reached: without it the budget is unknown, so nothing is paid.
   */
  private async reserve(
    req: PaymentRequest,
    decision: PolicyDecision,
    id: string,
  ): Promise<Admission> {
    if (!this.shareBudget) return this.admit(req, id, decision);
    let res: Admission | undefined;
    const timestamp = Date.now();
    const since = timestamp - this.evaluator.horizonMs;
    try {
      await this.audit.reserve(
        { id, timestamp, agentId: this.agentId, request: req, decision },
        since,
        (state) => {
          if (state.fault) {
            this.recheckFrom = Math.min(this.recheckFrom ?? since, since);
            if (!this.integrityFault) this.warnAltered(state.fault);
            this.integrityFault = state.fault;
            res = { decision: integrityBlock(state.fault) };
            return false;
          }
          this.absorb(state.entries);
          this.evaluator.setExternal(state.reservations);
          res = this.admit(req, id, decision);
          return res.reservation !== undefined;
        },
      );
    } catch (err) {
      if (res?.reservation) {
        // The store may have kept the reservation before it failed. Nothing was signed.
        await this.finalizeOrWarn({ req, decision, reservation: res.reservation });
      }
      throw err;
    }
    if (!res) throw new Error("the audit store did not ask whether to admit the payment");
    return res;
  }

  /**
   * The last word on a payment, with everything known at this moment. Synchronous: what
   * it checks cannot change before the budget is held.
   */
  private admit(req: PaymentRequest, id: string, decision: PolicyDecision): Admission {
    // Another process, or the wait for an approval, may have changed these since.
    if (this.integrityFault) return { decision: integrityBlock(this.integrityFault) };
    if (this.breaker?.isOpen()) return { decision: breakerBlock() };
    const binding = this.resources.check(req);
    if (!binding.passed) return { decision: overrule(decision, [binding]) };
    const res = this.evaluator.reserve(req, id);
    return res.ok
      ? { decision, reservation: res.reservation }
      : { decision: overrule(decision, res.failed) };
  }

  /**
   * Resolve an approved payment's budget and write its audit entry. Every approved
   * payment must end here exactly once. State moves before the write, so a failing
   * audit store cannot also lose the spend.
   */
  private async finalize(p: PendingPayment, settlement?: Settlement): Promise<void> {
    if (settlement?.success) {
      p.reservation.commit();
      await this.behavioral.observe(p.req);
      this.resources.bind(p.req.resourceUrl, p.req.recipient);
    } else if (settlement?.unconfirmed) {
      p.reservation.hold();
    } else {
      p.reservation.release();
    }
    this.absorbed.add(p.reservation.id);
    await this.audit.record(p.req, p.decision, settlement, p.reservation.id);
  }

  /**
   * finalize() for when something more important than a failed write is under way. Returns
   * the failure. The stored reservation then stays open and keeps counting as spent.
   */
  private async finalizeOrWarn(
    p: PendingPayment,
    settlement?: Settlement,
  ): Promise<Error | undefined> {
    try {
      await this.finalize(p, settlement);
      return undefined;
    } catch (err) {
      const outcome = settlement?.success
        ? `SETTLED (tx ${settlement.txHash ?? "unknown"})`
        : settlement
          ? "may have settled"
          : "was not sent";
      console.error(
        `agentctl: could not record payment ${p.reservation.id}, which ${outcome}: ` +
          errorText(err),
      );
      return err instanceof Error ? err : new Error(String(err));
    }
  }

  /**
   * Log a payment that was not made. If that fails the refusal still stands, so say so
   * and carry on rather than hide the decision behind a database error.
   */
  private async recordRefusal(req: PaymentRequest, decision: PolicyDecision): Promise<void> {
    const id = randomUUID();
    this.absorbed.add(id);
    try {
      await this.audit.record(req, decision, undefined, id);
    } catch (err) {
      console.error(`agentctl: could not record a refused payment: ${errorText(err)}`);
    }
  }

  /** Where execute() settles. Throws before anything is approved if it has nowhere to. */
  private facilitator(): FailoverFacilitatorClient {
    const testnet = CHAINS[this.wallet.chain]?.viemChain.testnet === true;
    const primary = this.facilitatorUrl ?? (testnet ? DEFAULT_TESTNET_FACILITATOR : undefined);
    if (!primary) {
      throw new Error(`execute() on ${this.wallet.chain} needs a facilitatorUrl`);
    }
    return FailoverFacilitatorClient.fromUrls([primary, ...this.facilitatorFallbackUrls]);
  }

  private async ensureSpine(): Promise<Spine> {
    if (this.spine) return this.spine;
    const account = await this.wallet.getSigner();
    // Only what signing the payment itself takes. Given chain access as well, the scheme
    // answers a server's gas-sponsoring offer by signing an unlimited token approval,
    // which no policy has seen and no log would show.
    const signer: ConstructorParameters<typeof ExactEvmScheme>[0] = {
      address: account.address,
      signTypedData: (message) => account.signTypedData(message),
    };
    const network = this.wallet.chain as `${string}:${string}`;

    // x402's own limit ($1 per payment) is off: the policy decides here.
    const guardedClient = new x402Client()
      .setSpendControls(false)
      .register(network, new ExactEvmScheme(signer))
      .onBeforePaymentCreation(async (ctx) => {
        const store = intentStore.getStore();
        const terms = ctx.selectedRequirements;
        const req = snapshotRequest(requirementsToPaymentRequest(terms, this.agentId, store));
        const overlong = validityProblem(terms.maxTimeoutSeconds, this.maxValiditySeconds);
        const { decision, reservation } = overlong
          ? { decision: blockedBy(overlong), reservation: undefined }
          : await this.runGuard(req);
        if (!reservation) {
          // Record HERE, not in onPaymentResponse: aborting makes the x402 client
          // throw, so the response hook never fires and a blocked payment — the
          // exact event the audit trail exists to capture — would go unrecorded.
          if (store) store.refused = decision;
          await this.recordRefusal(req, decision);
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
        // The server also chose who settles, so no facilitator is named here.
        const settlement: Settlement = ctx.settleResponse?.success
          ? { success: true, txHash: transactionId(ctx.settleResponse.transaction) }
          : { success: false, unconfirmed: true, nonce: pending.nonce };
        // The caller has paid for this response and must get it, recorded or not.
        await this.finalizeOrWarn(pending, settlement);
      });

    const plainClient = new x402Client()
      .setSpendControls(false)
      .register(network, new ExactEvmScheme(signer));

    if (this.solana) {
      const svmNetwork = this.solana.network ?? SOLANA_MAINNET_CAIP2;
      registerSvmScheme(guardedClient, this.solana.signer, svmNetwork);
      registerSvmScheme(plainClient, this.solana.signer, svmNetwork);
    }

    this.spine = { guardedClient, plainClient };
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
      maxTimeoutSeconds: Math.min(DEFAULT_MAX_VALIDITY_SECONDS, this.maxValiditySeconds),
      extra: { name: chain.usdcDomain.name, version: chain.usdcDomain.version },
    };
    return {
      x402Version: 2,
      resource: { url: req.resourceUrl ?? `agentctl://manual/${req.agentId}` },
      accepts: [requirements],
    };
  }
}

/** `llm` (if set) takes precedence; `llmApiKey` is a back-compat shortcut for Anthropic. */
function guardLLM(config: GuardConfig): LLMConfig | false {
  return config.llm ?? (config.llmApiKey ? { apiKey: config.llmApiKey } : {});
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
export { LLMUnavailableError, callLLM, resolveLLMConfig } from "./llm/client.js";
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
export { aggregateVerdict } from "./decision.js";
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
export { AuditLogger, defaultStore, hashEntry, recomputeEntryHash } from "./audit/logger.js";
export type { AnchorConfig, FlushResult, EntryProof, ReconcileResult } from "./audit/logger.js";
export { SqliteAuditStore } from "./audit/store.js";
export type { AuditStore, PaymentReservation, SpendState, StoredEntry } from "./audit/store.js";
export { PostgresAuditStore } from "./audit/postgres-store.js";
export type { PostgresPool } from "./audit/postgres-store.js";
export { MerkleAuditBatch, entryToLeaf, LEAF_TYPES, ZERO_ROOT } from "./audit/merkle.js";
export type { LeafContext, LeafTuple } from "./audit/merkle.js";
export { AuditAnchorClient, AUDIT_ANCHOR_ABI } from "./audit/anchor.js";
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
  amountText,
  getChain,
  recommendedAuthMethod,
} from "./constants.js";
export { errorText } from "./errors.js";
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
