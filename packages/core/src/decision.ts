import { isAddress } from "viem";
import type { PaymentRequest, PolicyCheck, PolicyDecision, Verdict } from "./types.js";

/** The pure half of the guard: request in, checks and verdicts out. No state, no I/O. */

/**
 * The guard's own copy of a request. The caller keeps a reference to the original and
 * could change it between the approval and the signature.
 *
 * Credentials and the query string are cut from the resource URL: API keys travel there,
 * and the URL goes into the log, to the approver, to the LLM and to the facilitator.
 */
export function snapshotRequest(req: PaymentRequest): PaymentRequest {
  const copy = { ...req };
  if (typeof copy.resourceUrl === "string") copy.resourceUrl = withoutSecrets(copy.resourceUrl);
  return Object.freeze(copy);
}

function withoutSecrets(resourceUrl: string): string {
  if (!URL.canParse(resourceUrl)) return resourceUrl;
  const url = new URL(resourceUrl);
  if (!url.username && !url.password && !url.search && !url.hash) return resourceUrl;
  url.username = "";
  url.password = "";
  url.search = "";
  url.hash = "";
  return url.toString();
}

/** A block decided by one failed check, before (or regardless of) any scoring. */
export function blockedBy(check: PolicyCheck, reason = check.message): PolicyDecision {
  return { verdict: "block", riskScore: 1, checks: [check], reason: `Blocked: ${reason}` };
}

function critical(id: string, message: string): PolicyCheck {
  return { id, passed: false, severity: "critical", message };
}

export function breakerBlock(): PolicyDecision {
  return blockedBy(
    critical("circuit-breaker", "circuit breaker open — agent frozen after repeated failures"),
    "circuit breaker open (agent frozen; reset required)",
  );
}

export function integrityBlock(fault: string): PolicyDecision {
  return blockedBy(
    critical("audit-integrity", `audit log was altered: ${fault}`),
    `audit log was altered (${fault}); an operator must review and accept it`,
  );
}

/** Why a server's demand for how long the signature stays valid is refused, or null. */
export function validityProblem(seconds: unknown, maxSeconds: number): PolicyCheck | null {
  if (typeof seconds === "number" && seconds > 0 && seconds <= maxSeconds) return null;
  return critical(
    "authorization-validity",
    `the server asks for a signature valid for ${String(seconds)}s; the limit is ${maxSeconds}s`,
  );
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

/** Boundary validation: returns a failing check, or null when the request is well-formed. */
export function validateRequest(req: PaymentRequest, agentId: string): PolicyCheck | null {
  // Budgets and history are kept per agent; a payment logged under another id would
  // never count against this one.
  if (req.agentId !== agentId) {
    return critical(
      "agent-mismatch",
      `request is for agent ${req.agentId}, this guard is ${agentId}`,
    );
  }
  // Plain JavaScript callers get no help from the types, and a number compares and adds
  // up differently from the token units every limit is kept in.
  if (typeof req.amount !== "bigint" || req.amount <= 0n) {
    return critical("invalid-amount", `payment amount must be a positive bigint (${req.amount})`);
  }
  for (const field of ["intent", "chain", "token", "recipient"] as const) {
    if (typeof req[field] !== "string") {
      return critical(`invalid-${field}`, `${field} must be a string`);
    }
  }
  if (req.resourceUrl != null && typeof req.resourceUrl !== "string") {
    return critical("invalid-resource-url", "resourceUrl must be a string");
  }
  // Solana addresses are base58, not hex — only apply the EVM check on EVM chains.
  if (req.chain.startsWith("eip155:")) {
    for (const field of ["recipient", "token"] as const) {
      const problem = addressProblem(req[field]);
      if (problem) return critical(`invalid-${field}`, `${field} ${problem} (got ${req[field]})`);
    }
  }
  if (!/^[a-z0-9-]{3,8}:[a-zA-Z0-9._-]{1,32}$/.test(req.chain)) {
    return critical("invalid-chain", `chain is not a valid CAIP-2 id (got ${req.chain})`);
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
  const failed = checks.filter((c) => !c.passed && c.severity === "critical");
  const behavioralCritical = failed.some((c) => c.id.startsWith("behavioral-"));
  const hardCritical = failed.some((c) => !c.id.startsWith("behavioral-"));
  const anomalyTriggered = score >= opts.anomalyThreshold || behavioralCritical;

  if (hardCritical || (anomalyTriggered && opts.anomalyAction === "block")) return "block";
  return opts.policyEscalate || anomalyTriggered ? "escalate" : "allow";
}

export function buildReason(verdict: Verdict, checks: PolicyCheck[], score: number): string {
  const risk = `risk ${score.toFixed(2)}`;
  if (verdict === "allow") return `Allowed (${risk})`;
  const failed = checks
    .filter((c) => !c.passed)
    .map((c) => c.message)
    .join("; ");
  const verb = verdict === "block" ? "Blocked" : "Escalated";
  return failed ? `${verb} (${risk}): ${failed}` : `${verb} (${risk})`;
}

/** Turn an earlier decision into a block because of checks that have failed since. */
export function overrule(decision: PolicyDecision, failed: PolicyCheck[]): PolicyDecision {
  const ids = new Set(failed.map((c) => c.id));
  const checks = [...decision.checks.filter((c) => !ids.has(c.id)), ...failed];
  return {
    ...decision,
    verdict: "block",
    checks,
    reason: buildReason("block", checks, decision.riskScore),
  };
}
