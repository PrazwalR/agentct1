import {
  type AuditEntry,
  type PaymentRequest,
  type PolicyDecision,
  type Settlement,
  amountText,
} from "@agentctl/core";

/**
 * Print text that agents, servers or a damaged log supplied. Control characters could
 * otherwise move the cursor and overwrite what the reader is meant to see.
 */
export function print(text = ""): void {
  console.log(text.replace(/[^\P{Cc}\n]|\p{Bidi_Control}/gu, "�"));
}

export const time = (ms: number): string => new Date(ms).toISOString();

export function paymentText(req: PaymentRequest): string {
  return `${amountText(req.amount, req.token)} → ${req.recipient.slice(0, 10)}…`;
}

function settlementText(s: Settlement | undefined): string {
  if (!s) return "—";
  if (s.txHash) return `tx ${s.txHash.slice(0, 12)}…`;
  if (s.success) return "settled";
  return s.unconfirmed ? "UNCONFIRMED (may have settled)" : "settle-failed";
}

export function entryText(e: AuditEntry): string {
  return (
    `${time(e.timestamp)}  ${e.decision.verdict.toUpperCase().padEnd(8)} ` +
    `${paymentText(e.request)}  ${settlementText(e.settlement)}  [${e.id.slice(0, 8)}]`
  );
}

/** "1 entry", "2 entries". */
export function count(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

const TAGS = { allow: "✓ ALLOW   ", escalate: "⚠ ESCALATE", block: "✗ BLOCK   " };

export function printDecision(req: PaymentRequest, decision: PolicyDecision): void {
  print(`\n  ${TAGS[decision.verdict]}  (risk score: ${decision.riskScore.toFixed(2)})`);
  print(`  Payment: ${paymentText(req)}  on ${req.chain}`);
  print(`  Intent:  ${JSON.stringify(req.intent)}`);
  print("  Checks:");
  if (decision.checks.length === 0) print("  ● (no rules fired)");
  for (const c of decision.checks) {
    const label = c.passed ? "PASS" : c.severity === "critical" ? "FAIL" : "WARN";
    print(`  ● ${c.id.padEnd(28)} ${label.padEnd(5)} ${c.message}`);
  }
  print(`  → ${decision.reason}\n`);
}
