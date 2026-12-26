import { text } from "node:stream/consumers";
import {
  type LLMConfig,
  type Settlement,
  ViemAdapter,
  compilePolicyObject,
  createGuard,
} from "@agentctl/core";
import type { Address, Hex } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { DEFAULT_CHAIN, withLog } from "./options.js";

interface BridgeRequest {
  intent?: string;
  amount: string;
  token: Address;
  recipient: Address;
  chain?: string;
  agentId?: string;
  resourceUrl?: string | null;
  /** Shared, persistent state. Every call is its own process, so without it nothing is remembered. */
  db?: string | null;
  /** `false` turns the LLM intent check off; an object configures it; else the environment does. */
  llm?: boolean | LLMConfig;
}

interface BridgeMessage {
  op?: string;
  policy?: unknown;
  request?: BridgeRequest;
  /** The answer a person gave to an escalation (op "reserve"). */
  approved?: boolean;
  /** The reservation: chosen by the caller for "reserve" (optional), required for "report". */
  id?: string;
  db?: string;
  outcome?: string;
  txHash?: Hex | null;
}

/** One JSON message on stdin, one JSON reply on stdout. */
export async function runBridge(): Promise<void> {
  const message = JSON.parse(await text(process.stdin)) as BridgeMessage;
  const op = message.op ?? "evaluate";
  if (op !== "evaluate" && op !== "reserve" && op !== "report") {
    throw new Error(`unknown op "${op}"`);
  }
  const reply = op === "report" ? await report(message) : await decide(message, op === "reserve");
  process.stdout.write(`${JSON.stringify(reply)}\n`);
}

async function decide({ policy, request, approved, id }: BridgeMessage, reserve: boolean) {
  if (!request) throw new Error("the message has no request");
  if (reserve && !request.db) throw new Error("reserve needs request.db");
  if (!/^\d{1,78}$/.test(String(request.amount))) {
    throw new Error("amount must be a whole number of token units");
  }
  const agentId = request.agentId ?? "bridge-agent";
  const chain = request.chain ?? DEFAULT_CHAIN;
  const guard = await createGuard({
    wallet: new ViemAdapter({ privateKey: generatePrivateKey(), chain }),
    policy: compilePolicyObject(policy, agentId, undefined, chain),
    llm: request.llm === true ? undefined : request.llm,
    auditStore: request.db ?? ":memory:",
  });
  try {
    const payment = {
      intent: request.intent ?? "",
      amount: BigInt(request.amount),
      token: request.token,
      recipient: request.recipient,
      chain,
      agentId,
      resourceUrl: request.resourceUrl ?? undefined,
    };
    const { decision, id: reservationId } = reserve
      ? await guard.reservePayment(payment, approved, id)
      : { decision: await guard.evaluate(payment), id: undefined };
    const { verdict, riskScore, reason, checks } = decision;
    return { reservationId, verdict, riskScore, reason, checks };
  } finally {
    await guard.auditLog.close();
  }
}

/** Second half of a reservation: the caller sent, or did not send, the payment. */
async function report({ db, id, outcome, txHash }: BridgeMessage) {
  if (!db || !id) throw new Error("report needs db and id");
  await withLog({ db }, (log) => log.resolveReservation(id, settlementFor(outcome, txHash)));
  return { ok: true };
}

function settlementFor(outcome: string | undefined, txHash?: Hex | null): Settlement {
  switch (outcome) {
    case "settled":
      return { success: true, ...(txHash ? { txHash } : {}) };
    case "failed":
      return { success: false };
    case "unknown":
      return { success: false, unconfirmed: true };
    default:
      throw new Error(`outcome must be settled, failed or unknown (got ${outcome})`);
  }
}
