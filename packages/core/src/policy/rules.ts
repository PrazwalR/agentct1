import { amountText } from "../constants.js";
import { hostOf } from "../intent/registry.js";
import type {
  AllowlistRule,
  CounterpartyRule,
  PaymentRequest,
  PolicyCheck,
  RateLimitRule,
  SpendCapRule,
  SpendWindow,
  TimeWindowRule,
} from "../types.js";

/** Snapshot of agent state a rule needs, computed by the evaluator. */
export interface RuleContext {
  req: PaymentRequest;
  now: number;
  /** Already-spent total (excluding the current request) in a window, for a token. */
  windowedSpend: (window: SpendWindow, token: string) => bigint;
  /** Count of payments within the last `windowSeconds` (excluding current). */
  recentPaymentCount: (windowSeconds: number) => number;
  isNewCounterparty: (addr: string) => boolean;
}

export interface RuleResult {
  check: PolicyCheck | null;
  /** This rule wants the payment escalated to a human. */
  escalate: boolean;
}

const pass = (id: string, message: string): RuleResult => ({
  check: { id, passed: true, severity: "info", message },
  escalate: false,
});

export function checkSpendCap(rule: SpendCapRule, ctx: RuleContext): RuleResult {
  if (rule.token.toLowerCase() !== ctx.req.token.toLowerCase()) {
    return { check: null, escalate: false };
  }
  const id = `spend-cap-${rule.window}`;
  const amount = ctx.req.amount;
  const prior = rule.window === "transaction" ? 0n : ctx.windowedSpend(rule.window, rule.token);
  const total = prior + amount;
  const text = (v: bigint): string => amountText(v, rule.token);

  if (total > rule.maxAmount) {
    return {
      check: {
        id,
        passed: false,
        severity: "critical",
        message: `${rule.window} spend ${text(total)} would exceed cap ${text(rule.maxAmount)}`,
      },
      escalate: false,
    };
  }
  if (rule.escalateAbove !== undefined && amount > rule.escalateAbove) {
    return {
      check: {
        id,
        passed: false,
        severity: "warning",
        message: `amount ${text(amount)} over escalation threshold ${text(rule.escalateAbove)}`,
      },
      escalate: true,
    };
  }
  return pass(id, `within ${rule.window} cap (${text(total)} / ${text(rule.maxAmount)})`);
}

/**
 * Match a resource URL against one allowlist entry.
 *
 * Entries are host-based, optionally with a path prefix: "api.trusted.com" or
 * "api.trusted.com/v2". A bare substring match would be trivially bypassable —
 * `https://evil.example/?ref=api.trusted.com` contains "api.trusted.com" — so the
 * URL is parsed and the host compared structurally.
 */
function resourceMatches(url: URL, entry: string): boolean {
  const slash = entry.indexOf("/");
  const entryHost = slash === -1 ? entry : entry.slice(0, slash);
  const entryPath = slash === -1 ? "" : entry.slice(slash);
  if (!entryHost) return false;

  const host = hostOf(url);
  // Exact host, or a subdomain of it — never a host that merely ends with the
  // entry's characters (`evil-api.trusted.com.attacker.net` must not match).
  const hostOk = host === entryHost || host.endsWith(`.${entryHost}`);
  if (!hostOk) return false;
  if (!entryPath) return true;

  const path = url.pathname.toLowerCase();
  // "/v2" allows "/v2" and "/v2/..." but not "/v2xyz".
  const prefix = entryPath.replace(/\/+$/, "");
  return path === prefix || path.startsWith(`${prefix}/`);
}

export function checkAllowlist(rule: AllowlistRule, ctx: RuleContext): RuleResult {
  const id = `allowlist-${rule.mode}`;
  const target =
    rule.mode === "recipients" ? ctx.req.recipient.toLowerCase() : (ctx.req.resourceUrl ?? "");
  // Normalize here rather than trusting the policy's author: compilePolicy lowercases
  // its output, but a hand-written policy.json with EIP-55 checksummed addresses (the
  // form every explorer and wallet emits) would otherwise match nothing — silently
  // blocking every payment under `enforce`, or warning on every legitimate one without.
  // Empty entries are dropped: they would match everything and turn the rule into a no-op.
  const entries = rule.entries.map((e) => e.trim().toLowerCase()).filter((e) => e.length > 0);
  const ok =
    rule.mode === "recipients" ? entries.includes(target) : matchesResource(target, entries);

  if (ok) return pass(id, `${rule.mode} allowlisted`);
  if (rule.enforce) {
    return {
      check: {
        id,
        passed: false,
        severity: "critical",
        message: `${rule.mode} ${target || "(none)"} not on allowlist`,
      },
      escalate: false,
    };
  }
  return {
    check: {
      id,
      passed: false,
      severity: "warning",
      message: `${rule.mode} ${target || "(none)"} not on allowlist (warn only)`,
    },
    escalate: false,
  };
}

/** Parse the resource URL and test it against every entry. Unparseable → fail closed. */
function matchesResource(target: string, entries: string[]): boolean {
  if (target.length === 0 || entries.length === 0) return false;
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    return false; // not a URL we can reason about — do not allowlist it
  }
  return entries.some((e) => resourceMatches(url, e));
}

export function checkRateLimit(rule: RateLimitRule, ctx: RuleContext): RuleResult {
  const id = "rate-limit";
  const count = ctx.recentPaymentCount(rule.windowSeconds) + 1; // include current
  if (count > rule.maxPayments) {
    return {
      check: {
        id,
        passed: false,
        severity: "critical",
        message: `${count} payments in ${rule.windowSeconds}s exceeds limit ${rule.maxPayments}`,
      },
      escalate: false,
    };
  }
  return pass(id, `${count}/${rule.maxPayments} payments in ${rule.windowSeconds}s window`);
}

export function checkCounterparty(rule: CounterpartyRule, ctx: RuleContext): RuleResult {
  const id = "counterparty-new";
  if (!rule.flagNewRecipients) return { check: null, escalate: false };
  if (!ctx.isNewCounterparty(ctx.req.recipient)) {
    return pass(id, "known counterparty");
  }
  return {
    check: {
      id,
      passed: false,
      severity: rule.action === "block" ? "critical" : "warning",
      message: `first payment ever to ${ctx.req.recipient.slice(0, 10)}…`,
    },
    escalate: rule.action === "escalate",
  };
}

export function checkTimeWindow(rule: TimeWindowRule, ctx: RuleContext): RuleResult {
  const id = "time-window";
  const hour = new Date(ctx.now).getUTCHours();
  const [start, end] = rule.allowedHours;
  // Support windows that wrap past midnight (e.g. [22, 6]); start === end means
  // "no restriction" (24h) rather than a collapsed, always-blocking window.
  const inWindow =
    start === end ? true : start < end ? hour >= start && hour < end : hour >= start || hour < end;
  if (inWindow) {
    return pass(id, `${hour}:00 UTC within allowed ${start}-${end}`);
  }
  return {
    check: {
      id,
      passed: false,
      severity: rule.action === "block" ? "critical" : "warning",
      message: `${hour}:00 UTC outside allowed window ${start}-${end}`,
    },
    escalate: rule.action === "escalate",
  };
}
