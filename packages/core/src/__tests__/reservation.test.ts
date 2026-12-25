import { afterEach, describe, expect, it } from "vitest";
import { type RequestListener, type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { type Address, type Hex, parseUnits } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { encodePaymentRequiredHeader, encodePaymentResponseHeader } from "@x402/core/http";
import { type AgentGuard, SettlementUnconfirmedError, createGuard } from "../index.js";
import { ViemAdapter } from "../adapters/viem.js";
import { hashEntry } from "../audit/logger.js";
import { SqliteAuditStore } from "../audit/store.js";
import { PolicyEvaluator } from "../policy/evaluator.js";
import type { PaymentRequest, Policy, PolicyRule } from "../types.js";

/**
 * Budget is held from approval until the payment's outcome is known. Two failures
 * motivated this: parallel payments each saw the same unspent budget, and a dropped
 * connection during settlement left no audit row and no counted spend.
 */

const CHAIN = "eip155:84532";
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as Address;
const PAYEE = "0x1111111111111111111111111111111111111111" as Address;
const TX = `0x${"ab".repeat(32)}` as Hex;

const cleanup: Array<() => unknown> = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) await fn();
});

const DAY_CAP: PolicyRule = {
  type: "spend-cap",
  window: "day",
  maxAmount: parseUnits("20", 6),
  token: USDC,
};

function policy(...rules: PolicyRule[]): Policy {
  return { agentId: "r-agent", rules, anomalyThreshold: 0.99, anomalyAction: "escalate" };
}

function req(usd: string): PaymentRequest {
  return {
    intent: "buy compute",
    amount: parseUnits(usd, 6),
    token: USDC,
    recipient: PAYEE,
    chain: CHAIN,
    agentId: "r-agent",
  };
}

async function serve(handler: RequestListener): Promise<string> {
  const server: Server = createServer(handler);
  cleanup.push(() => {
    server.closeAllConnections();
    server.close();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function makeGuard(
  extra: Partial<Parameters<typeof createGuard>[0]> = {},
): Promise<AgentGuard> {
  const guard = await createGuard({
    wallet: new ViemAdapter({ privateKey: generatePrivateKey(), chain: CHAIN }),
    policy: policy(DAY_CAP),
    auditStore: ":memory:",
    ...extra,
  });
  if (extra.auditStore === undefined) cleanup.push(() => guard.auditLog.close());
  return guard;
}

/** Settles everything, slowly enough for parallel payments to overlap. */
async function goodFacilitator(): Promise<{ url: string; calls: () => number }> {
  let calls = 0;
  const url = await serve((r, res) => {
    r.resume().on("end", () => {
      calls++;
      setTimeout(() => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ success: true, transaction: TX, network: CHAIN }));
      }, 20);
    });
  });
  return { url, calls: () => calls };
}

/** Takes the signed payment, then drops the connection without answering. */
const droppingFacilitator = () =>
  serve((r) => {
    r.resume().on("end", () => r.socket.destroy());
  });

/** A paid resource; `onPaid` answers the request that carries the signature. */
const paidResource = (usd: string, onPaid: RequestListener) =>
  serve((r, res) => {
    if (r.headers["payment-signature"]) return onPaid(r, res);
    res.writeHead(402, {
      "PAYMENT-REQUIRED": encodePaymentRequiredHeader({
        x402Version: 2,
        resource: { url: "http://resource.test/paid" },
        accepts: [
          {
            scheme: "exact",
            network: CHAIN,
            asset: USDC,
            amount: parseUnits(usd, 6).toString(),
            payTo: PAYEE,
            maxTimeoutSeconds: 3600,
            extra: { name: "USDC", version: "2" },
          },
        ],
      }),
    });
    res.end("{}");
  });

const settled =
  (success: boolean): RequestListener =>
  (_r, res) => {
    res.writeHead(success ? 200 : 402, {
      "PAYMENT-RESPONSE": encodePaymentResponseHeader({
        success,
        transaction: success ? TX : "",
        network: CHAIN,
      } as never),
    });
    res.end("{}");
  };

describe("parallel payments", () => {
  it("execute(): only as many settle as the cap allows", async () => {
    const f = await goodFacilitator();
    const guard = await makeGuard({ facilitatorUrl: f.url });

    const results = await Promise.all([1, 2, 3].map(() => guard.execute(req("15"))));

    expect(results.filter((r) => r.executed)).toHaveLength(1);
    expect(results.filter((r) => r.decision.verdict === "block")).toHaveLength(2);
    expect(f.calls()).toBe(1);
    expect(await guard.auditLog.list()).toHaveLength(3);
  });

  it("execute(): the rate limit holds too", async () => {
    const f = await goodFacilitator();
    const guard = await makeGuard({
      facilitatorUrl: f.url,
      policy: policy({ type: "rate-limit", maxPayments: 2, windowSeconds: 3600 }),
    });
    const results = await Promise.all([1, 2, 3, 4].map(() => guard.execute(req("1"))));
    expect(results.filter((r) => r.executed)).toHaveLength(2);
  });

  it("guardedFetch(): only as many pay as the cap allows", async () => {
    let paid = 0;
    const url = await paidResource("15", (r, res) => {
      paid++;
      settled(true)(r, res);
    });
    const guard = await makeGuard();
    const gfetch = await guard.guardedFetch();

    const statuses = (await Promise.all([1, 2, 3].map(() => gfetch(url)))).map((r) => r.status);

    expect(statuses.sort()).toEqual([200, 403, 403]);
    expect(paid).toBe(1);
  });

  it("an approval cannot push spending over the cap", async () => {
    const f = await goodFacilitator();
    const approvals: Array<(ok: boolean) => void> = [];
    const guard = await makeGuard({
      facilitatorUrl: f.url,
      policy: policy({ ...DAY_CAP, escalateAbove: parseUnits("1", 6) }),
      onEscalation: () => new Promise((resolve) => approvals.push(resolve)),
    });

    const running = [guard.execute(req("15")), guard.execute(req("15"))];
    await expect.poll(() => approvals.length).toBe(2);
    for (const approve of approvals) approve(true);
    const results = await Promise.all(running);

    expect(results.map((r) => r.decision.verdict).sort()).toEqual(["block", "escalate"]);
    expect(f.calls()).toBe(1);
  });
});

describe("unknown outcomes", () => {
  it("execute(): a dropped settlement is audited, counted, and survives a restart", async () => {
    const auditStore = new SqliteAuditStore(":memory:");
    cleanup.push(() => auditStore.close());
    const facilitatorUrl = await droppingFacilitator();
    const guard = await makeGuard({ auditStore, facilitatorUrl });

    const err = await guard.execute(req("15")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SettlementUnconfirmedError);

    const entries = await guard.auditLog.list();
    expect(entries).toHaveLength(1);
    expect(entries[0]?.settlement).toMatchObject({ success: false, unconfirmed: true });
    expect(entries[0]?.settlement?.nonce).toMatch(/^0x[0-9a-f]{64}$/);
    expect((await guard.evaluate(req("15"))).verdict).toBe("block");

    const restarted = await makeGuard({ auditStore, facilitatorUrl });
    expect(restarted.hydrationReport?.tampered).toBe(0);
    expect((await restarted.evaluate(req("15"))).verdict).toBe("block");
  });

  it.each<[string, RequestListener]>([
    ["drops the connection", (r) => r.socket.destroy()],
    ["sends no receipt", (_r, res) => res.end("{}")],
    ["claims the payment failed", settled(false)],
  ])("guardedFetch(): counts the spend when the server %s", async (_name, onPaid) => {
    const url = await paidResource("15", onPaid);
    const guard = await makeGuard();
    await (await guard.guardedFetch())(url).catch(() => undefined);

    const entries = await guard.auditLog.list();
    expect(entries).toHaveLength(1);
    expect(entries[0]?.settlement).toMatchObject({ success: false, unconfirmed: true });
    expect((await guard.evaluate(req("15"))).verdict).toBe("block");
  });

  it("guardedFetch(): a network failure after approval is not reported as blocked", async () => {
    const url = await paidResource("15", (r) => r.socket.destroy());
    const guard = await makeGuard({
      policy: policy({ ...DAY_CAP, escalateAbove: parseUnits("1", 6) }),
      onEscalation: async () => true,
    });
    await expect((await guard.guardedFetch())(url)).rejects.toThrow();
  });

  it("does not make the payee a known counterparty", () => {
    const e = new PolicyEvaluator(
      policy({ type: "counterparty", flagNewRecipients: true, action: "block" }),
    );
    const r = e.reserve(req("1"));
    if (!r.ok) throw new Error("expected a reservation");
    r.reservation.hold();
    return expect(e.evaluate(req("1"))).resolves.toMatchObject({
      checks: [{ id: "counterparty-new", passed: false }],
    });
  });
});

describe("definite outcomes", () => {
  it("guardedFetch(): a paid request returns the resource and records the settlement", async () => {
    const url = await paidResource("15", settled(true));
    const guard = await makeGuard();
    expect((await (await guard.guardedFetch())(url)).status).toBe(200);

    const entries = await guard.auditLog.list();
    expect(entries).toHaveLength(1);
    expect(entries[0]?.settlement).toMatchObject({ success: true, txHash: TX });
    expect((await guard.evaluate(req("15"))).verdict).toBe("block");
  });

  it("gives the budget back when signing fails, and still audits the attempt", async () => {
    const wallet = new ViemAdapter({ privateKey: generatePrivateKey(), chain: CHAIN });
    const getSigner = wallet.getSigner.bind(wallet);
    wallet.getSigner = async () => ({
      ...(await getSigner()),
      signTypedData: async () => {
        throw new Error("signer offline");
      },
    });
    const url = await paidResource("15", settled(true));
    const guard = await makeGuard({ wallet });

    await expect(guard.execute(req("15"))).rejects.toThrow("signer offline");
    await expect((await guard.guardedFetch())(url)).rejects.toThrow("signer offline");

    const entries = await guard.auditLog.list();
    expect(entries.map((e) => e.settlement)).toEqual([undefined, undefined]);
    expect((await guard.evaluate(req("15"))).verdict).toBe("allow");
  });

  it("resolves a reservation only once", async () => {
    const e = new PolicyEvaluator(policy(DAY_CAP));
    const r = e.reserve(req("15"));
    if (!r.ok) throw new Error("expected a reservation");
    r.reservation.commit();
    r.reservation.release();
    expect(e.reserve(req("15")).ok).toBe(false);
  });
});

describe("audit hash", () => {
  const r = {
    ...req("1"),
    intent: "i",
    amount: 1n,
    token: "0xAa" as Address,
    recipient: "0xBb" as Address,
    agentId: "a",
  };
  const d = {
    verdict: "allow" as const,
    riskScore: 0,
    checks: [{ id: "x", passed: true, severity: "info" as const, message: "" }],
    reason: "",
  };
  const failed = { success: false, facilitator: "f" };

  it("is unchanged for entries written before `unconfirmed` existed", () => {
    expect(hashEntry(r, d, failed)).toBe(
      "0xc4c5dc7a06e7d3f420350b55f787762260eae3d77dcb3c6e883158ce04abfd28",
    );
  });

  it("covers `unconfirmed`, so it cannot be edited away to regain budget", () => {
    expect(hashEntry(r, d, { ...failed, unconfirmed: true })).not.toBe(hashEntry(r, d, failed));
  });
});
