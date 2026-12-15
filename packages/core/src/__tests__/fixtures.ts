import { mkdtempSync, rmSync } from "node:fs";
import { type RequestListener, type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodePaymentRequiredHeader } from "@x402/core/http";
import { type Address, parseUnits } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { afterEach, beforeEach, vi } from "vitest";
import { ViemAdapter } from "../adapters/viem.js";
import { type AgentGuard, type GuardConfig, createGuard } from "../index.js";
import type { PaymentRequest, Policy, PolicyRule, SpendCapRule } from "../types.js";

export const CHAIN = "eip155:84532";
export const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as Address;
export const PAYEE = "0x1111111111111111111111111111111111111111" as Address;
export const EVIL = "0x9999999999999999999999999999999999999999" as Address;
export const TX = `0x${"ab".repeat(32)}`;
export const DAY = 86_400_000;

export const cap = (usd: string, over: Partial<SpendCapRule> = {}): SpendCapRule => ({
  type: "spend-cap",
  window: "day",
  maxAmount: parseUnits(usd, 6),
  token: USDC,
  ...over,
});

export const policyOf = (...rules: PolicyRule[]): Policy => ({
  agentId: "a",
  rules,
  anomalyThreshold: 0.99,
  anomalyAction: "escalate",
});

export const pay = (usd: string, over: Partial<PaymentRequest> = {}): PaymentRequest => ({
  intent: "buy compute",
  amount: parseUnits(usd, 6),
  token: USDC,
  recipient: PAYEE,
  chain: CHAIN,
  agentId: "a",
  ...over,
});

/** A 402 payment demand, as a server's response header. */
export const terms = (over: object = {}, extensions?: object): string =>
  encodePaymentRequiredHeader({
    x402Version: 2,
    resource: { url: "http://resource.test/" },
    accepts: [
      {
        scheme: "exact",
        network: CHAIN,
        asset: USDC,
        amount: "1000000",
        payTo: PAYEE,
        maxTimeoutSeconds: 3600,
        extra: { name: "USDC", version: "2" },
        ...over,
      },
    ],
    extensions,
  } as never);

/** A scratch directory, servers and guards that are cleaned up after each test. */
export function sandbox() {
  const servers: Server[] = [];
  const guards: AgentGuard[] = [];
  const box = {
    dir: "",
    /** The audit database that guard() uses unless told otherwise. */
    file: "",
    warnings: [] as string[],

    async guard(rules: PolicyRule[] = [cap("20")], over: Partial<GuardConfig> = {}) {
      const g = await createGuard({
        wallet: new ViemAdapter({ privateKey: generatePrivateKey() }),
        policy: policyOf(...rules),
        auditStore: box.file,
        ...over,
      });
      guards.push(g);
      return g;
    },

    async serve(handler: RequestListener): Promise<string> {
      const server = createServer(handler);
      servers.push(server);
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
      return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    },

    /** A facilitator that gives the same answer to everything and keeps what it was sent. */
    async facilitator(answer: object = { success: true, transaction: TX, network: CHAIN }) {
      const settled: Array<{ to: string; value: string }> = [];
      const url = await box.serve((req, res) => {
        let body = "";
        req
          .on("data", (c) => (body += c))
          .on("end", () => {
            settled.push(JSON.parse(body).paymentPayload.payload.authorization);
            res.setHeader("content-type", "application/json");
            res.end(JSON.stringify(answer));
          });
      });
      return { url, settled };
    },
  };

  /** A payment that went through, by the two-step path. */
  const settle = async (g: AgentGuard, usd: string, over: Partial<PaymentRequest> = {}) => {
    const { id } = await g.reservePayment(pay(usd, over), true);
    if (!id) throw new Error("expected the payment to be allowed");
    await g.auditLog.resolveReservation(id, { success: true });
  };

  beforeEach(() => {
    box.dir = mkdtempSync(join(tmpdir(), "agentctl-"));
    box.file = join(box.dir, "a.sqlite");
    box.warnings.length = 0;
    const keep = (m: unknown): void => void box.warnings.push(String(m));
    vi.spyOn(console, "warn").mockImplementation(keep);
    vi.spyOn(console, "error").mockImplementation(keep);
  });
  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    for (const g of guards.splice(0)) await g.auditLog.close();
    for (const s of servers.splice(0)) {
      s.closeAllConnections();
      s.close();
    }
    rmSync(box.dir, { recursive: true, force: true });
  });
  return Object.assign(box, { settle });
}
