import { randomUUID } from "node:crypto";
import type { PaymentReservation } from "../audit/store.js";
import type {
  AuditEntry,
  PaymentRequest,
  Policy,
  PolicyCheck,
  PolicyRule,
  SpendWindow,
} from "../types.js";
import {
  type RuleContext,
  type RuleResult,
  checkAllowlist,
  checkCounterparty,
  checkRateLimit,
  checkSpendCap,
  checkTimeWindow,
} from "./rules.js";

export interface EvaluationResult {
  checks: PolicyCheck[];
  /** At least one rule wants this payment escalated to a human. */
  escalate: boolean;
}

interface SpendRecord {
  /** Audit entry / reservation id, so the same payment is never counted twice. */
  id: string;
  ts: number;
  amount: bigint;
  token: string;
  /** Replayed from the audit log rather than observed in this process. */
  hydrated?: boolean;
  /** Reserved for a payment still in flight; counts in every window until resolved. */
  pending?: boolean;
  /** Someone else makes this payment; the audit log will say how it ended. */
  handedOver?: boolean;
}

/**
 * Budget held for one approved payment while it is in flight. Exactly one of these
 * applies; calls after the first are ignored.
 */
export interface Reservation {
  readonly id: string;
  /** The payment settled: keep the spend and remember the counterparty. */
  commit(): void;
  /** The outcome is unknown: keep the spend, but learn nothing from it. */
  hold(): void;
  /** No signed authorization left this process: give the budget back. */
  release(): void;
  /** The caller pays, and reports to the audit log. Spent until that says otherwise. */
  handOver(): void;
}

export type ReserveResult =
  { ok: true; reservation: Reservation } | { ok: false; failed: PolicyCheck[] };

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

/**
 * Runs the deterministic policy rules against a payment request and tracks
 * per-agent runtime state (rolling spend windows, payment timestamps, seen
 * counterparties). Dry-run evaluate() calls never mutate it: state advances only
 * through reserve(), for a payment about to be signed, and observe().
 */
export class PolicyEvaluator {
  readonly anomalyThreshold: number;
  readonly anomalyAction: "block" | "escalate";

  /** How far back any rule looks. */
  readonly horizonMs: number;

  private payments: SpendRecord[] = [];
  /** This run's settled spend that prune() dropped, by token. */
  private readonly sessionSpend = new Map<string, bigint>();
  /** Payments other processes have in flight, as of the last look at the store. */
  private external: SpendRecord[] = [];
  private readonly seen = new Set<string>();

  constructor(private readonly policy: Policy) {
    this.anomalyThreshold = policy.anomalyThreshold;
    this.anomalyAction = policy.anomalyAction;
    this.horizonMs = Math.max(
      DAY_MS,
      ...policy.rules.map((r) => (r.type === "rate-limit" ? r.windowSeconds * 1000 : 0)),
    );
  }

  async evaluate(req: PaymentRequest, now = Date.now()): Promise<EvaluationResult> {
    const ctx = this.context(req, now);
    const checks: PolicyCheck[] = [];
    let escalate = false;
    let spendCapRules = 0;
    let spendCapApplied = 0;
    for (const rule of this.policy.rules) {
      if (rule.type === "spend-cap") spendCapRules++;
      const res = dispatch(rule, ctx);
      if (res.check) {
        checks.push(res.check);
        if (rule.type === "spend-cap") spendCapApplied++;
      }
      if (res.escalate) escalate = true;
    }
    // The seller names the token. If the policy caps spending but none of its caps
    // cover this token, the payment would be unlimited, so refuse it.
    if (spendCapRules > 0 && spendCapApplied === 0) {
      checks.push({
        id: "spend-cap-coverage",
        passed: false,
        severity: "critical",
        message: `no spend cap covers token ${req.token}; add one to allow payments in it`,
      });
    }
    return { checks, escalate };
  }

  /**
   * Atomically re-check the cumulative limits and hold budget for this payment.
   *
   * evaluate() alone cannot enforce a cap: other payments may be approved between
   * its answer and this one settling (an LLM check or a human approval can take
   * minutes), and each would see the same unspent budget. This method is synchronous
   * on purpose — an await between the check and the push would reopen that race.
   *
   * Knows only what this evaluator has been told. AgentGuard calls it under the audit
   * store's lock, after hydrate() and setExternal(), to cover other processes too.
   */
  reserve(req: PaymentRequest, id: string = randomUUID(), now = Date.now()): ReserveResult {
    this.prune(now);
    const ctx = this.context(req, now);
    const failed: PolicyCheck[] = [];
    for (const rule of this.policy.rules) {
      if (rule.type !== "spend-cap" && rule.type !== "rate-limit") continue;
      const { check } = dispatch(rule, ctx);
      if (check && !check.passed && check.severity === "critical") failed.push(check);
    }
    if (failed.length > 0) return { ok: false, failed };

    const record: SpendRecord = {
      id,
      ts: now,
      amount: req.amount,
      token: req.token.toLowerCase(),
      pending: true,
    };
    this.payments.push(record);

    const resolve = (apply: () => void) => (): void => {
      if (!record.pending) return;
      record.pending = false;
      record.ts = Date.now();
      apply();
    };
    return {
      ok: true,
      reservation: {
        id,
        commit: resolve(() => this.seen.add(req.recipient.toLowerCase())),
        hold: resolve(() => {}),
        release: resolve(() => this.payments.splice(this.payments.indexOf(record), 1)),
        handOver: resolve(() => (record.handedOver = true)),
      },
    };
  }

  /** Record a settled payment, advancing spend windows + counterparty memory. */
  observe(req: PaymentRequest, at = Date.now()): void {
    this.payments.push({
      id: randomUUID(),
      ts: at,
      amount: req.amount,
      token: req.token.toLowerCase(),
    });
    this.seen.add(req.recipient.toLowerCase());
  }

  /**
   * Rebuild state from recorded history so spend windows and counterparty memory
   * survive a restart — without this, "max $20/day" silently resets every time the
   * process starts and is not actually enforced.
   *
   * The two kinds of state have deliberately different horizons:
   *   • counterparty memory is seeded from the ENTIRE history — recognizing a
   *     previously-paid recipient across restarts is the whole point of the rule;
   *   • spend records only matter as far back as the longest rule window, so older
   *     entries are dropped.
   *
   * Replayed spend records are tagged `hydrated` and excluded from the `session`
   * window, which stays process-scoped — otherwise "session" would silently come
   * to mean "all recorded history".
   *
   * `spendOnly` entries (edited rows, unconfirmed settlements) use up budget but do
   * not make their recipient a known counterparty. Payments already known by id are
   * skipped, so this can be called again as other processes add entries.
   */
  hydrate(entries: AuditEntry[], spendOnly: AuditEntry[] = [], now = Date.now()): void {
    const cutoff = now - this.horizonMs;
    const known = new Set(this.payments.map((p) => p.id));
    for (const e of entries) this.seen.add(e.request.recipient.toLowerCase());
    for (const e of [...entries, ...spendOnly]) {
      if (e.timestamp > cutoff && !known.has(e.id)) {
        this.payments.push({
          id: e.id,
          ts: e.timestamp,
          amount: e.request.amount,
          token: e.request.token.toLowerCase(),
          hydrated: true,
        });
      }
    }
    this.payments.sort((a, b) => a.ts - b.ts);
  }

  /**
   * Apply outcomes from the audit log to payments whose budget was handed over. Returns
   * the ids of those it closed.
   */
  closeReported(outcomes: ReadonlyMap<string, { spent: boolean; at: number }>): Set<string> {
    const closed = new Set<string>();
    this.payments = this.payments.filter((p) => {
      const outcome = p.handedOver ? outcomes.get(p.id) : undefined;
      if (!outcome) return true;
      closed.add(p.id);
      p.handedOver = false;
      p.ts = outcome.at;
      return outcome.spent;
    });
    return closed;
  }

  /**
   * Replace the picture of payments held by other processes. They age out of each
   * window like settled ones, so one abandoned by a crash cannot hold budget forever.
   */
  setExternal(reservations: PaymentReservation[]): void {
    const known = new Set(this.payments.map((p) => p.id));
    this.external = reservations
      .filter((r) => !known.has(r.id))
      .map((r) => ({
        id: r.id,
        ts: r.timestamp,
        amount: r.request.amount,
        token: r.request.token.toLowerCase(),
        hydrated: true,
      }));
  }

  /** Forget settled payments no rule can see any more, keeping what "session" needs. */
  private prune(now: number): void {
    const cutoff = now - this.horizonMs;
    const old = (p: SpendRecord): boolean => !p.pending && p.ts <= cutoff;
    for (const p of this.payments) {
      if (!old(p) || p.hydrated) continue;
      this.sessionSpend.set(p.token, (this.sessionSpend.get(p.token) ?? 0n) + p.amount);
    }
    this.payments = this.payments.filter((p) => !old(p));
  }

  private context(req: PaymentRequest, now: number): RuleContext {
    return {
      req,
      now,
      windowedSpend: (window, token) => this.windowedSpend(window, token, now),
      recentPaymentCount: (windowSeconds) =>
        [...this.payments, ...this.external].filter(
          (p) => p.pending || p.ts > now - windowSeconds * 1000,
        ).length,
      isNewCounterparty: (addr) => !this.seen.has(addr.toLowerCase()),
    };
  }

  private windowedSpend(window: SpendWindow, token: string, now: number): bigint {
    const cutoff = window === "hour" ? now - HOUR_MS : window === "day" ? now - DAY_MS : 0;
    const t = token.toLowerCase();
    return (
      [...this.payments, ...this.external]
        .filter((p) => p.token === t && (p.pending || p.ts > cutoff))
        // "session" means this process's run, not all of recorded history.
        .filter((p) => window !== "session" || !p.hydrated)
        .reduce(
          (sum, p) => sum + p.amount,
          window === "session" ? (this.sessionSpend.get(t) ?? 0n) : 0n,
        )
    );
  }
}

function dispatch(rule: PolicyRule, ctx: RuleContext): RuleResult {
  switch (rule.type) {
    case "spend-cap":
      return checkSpendCap(rule, ctx);
    case "allowlist":
      return checkAllowlist(rule, ctx);
    case "rate-limit":
      return checkRateLimit(rule, ctx);
    case "counterparty":
      return checkCounterparty(rule, ctx);
    case "time-window":
      return checkTimeWindow(rule, ctx);
  }
}
