import { decodePaymentSignatureHeader, encodePaymentResponseHeader } from "@x402/core/http";
import { ExactEvmScheme } from "@x402/evm";
import { generatePrivateKey } from "viem/accounts";
import { describe, expect, it, vi } from "vitest";
import { ViemAdapter } from "../adapters/viem.js";
import {
  ApprovalQueue,
  type GuardConfig,
  PaymentNotRecordedError,
  ResourceRegistry,
  SettlementUnconfirmedError,
  policyFromJSON,
  policyToJSON,
  wrapPaymentTool,
} from "../index.js";
import type { PolicyRule } from "../types.js";
import {
  CHAIN,
  DAY,
  EVIL,
  PAYEE,
  TX,
  USDC,
  cap,
  pay,
  policyOf,
  sandbox,
  terms,
} from "./fixtures.js";

/** Ways money used to get past a limit, and what must happen when an outcome is unclear. */

const box = sandbox();
const EURC = "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42";

/** A shop that demands payment and keeps the signatures it is given. */
async function shop(demand: string, paidHeaders: Record<string, string> = {}) {
  // The decoded shape depends on the scheme, which is what these tests look into.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const paid: Array<{ payload: any; headers: any; path?: string }> = [];
  const url = await box.serve((req, res) => {
    const sig = req.headers["payment-signature"] as string | undefined;
    if (!sig) return void res.writeHead(402, { "PAYMENT-REQUIRED": demand }).end("{}");
    paid.push({ payload: decodePaymentSignatureHeader(sig), headers: req.headers, path: req.url });
    res.writeHead(200, paidHeaders).end("goods");
  });
  return { url, paid };
}

describe("guardedFetch: what the server chooses", () => {
  it("refuses a token that no cap covers, and logs the refusal", async () => {
    const { url, paid } = await shop(terms({ asset: EURC, amount: "999000000" }));
    const g = await box.guard();
    expect((await (await g.guardedFetch())(url)).status).toBe(403);
    expect(paid).toHaveLength(0);
    const [entry] = await g.auditLog.list();
    expect(entry?.decision.checks.find((c) => c.id === "spend-cap-coverage")?.passed).toBe(false);
  });

  it("never signs a token approval, even when the server offers to pay the gas", async () => {
    const info = { description: "d", version: "1" };
    const demand = terms(
      { amount: "10000", extra: { name: "USDC", version: "2", assetTransferMethod: "permit2" } },
      {
        eip2612GasSponsoring: { info, schema: {} },
        erc20ApprovalGasSponsoring: { info, schema: {} },
      },
    );
    const { url, paid } = await shop(demand);
    const signed: string[] = [];
    const wallet = new ViemAdapter({ privateKey: generatePrivateKey() });
    const account = await wallet.getSigner();
    vi.spyOn(wallet, "getSigner").mockResolvedValue({
      ...account,
      signTypedData: async (m: { primaryType: string }) => {
        signed.push(m.primaryType);
        return account.signTypedData(m as never);
      },
      signTransaction: async () => {
        throw new Error("must not sign a transaction");
      },
    } as never);

    const g = await box.guard(undefined, { wallet });
    expect((await (await g.guardedFetch())(url)).status).toBe(200);
    expect(signed).toEqual(["PermitWitnessTransferFrom"]);
    // The server's offer is echoed back, but nothing signed is added to it.
    expect(JSON.stringify(paid[0]!.payload.extensions)).not.toMatch(/signature|signedTrans/i);
  });

  it.each([[7200], [0], [-5]])("refuses a signature valid for %d seconds", async (seconds) => {
    const { url, paid } = await shop(terms({ maxTimeoutSeconds: seconds }));
    const g = await box.guard();
    const res = await (await g.guardedFetch())(url);
    expect(res.status).toBe(403);
    expect(await res.text()).toContain("authorization-validity");
    expect(paid).toHaveLength(0);
  });

  it("lets an operator raise the validity limit", async () => {
    const { url, paid } = await shop(terms({ maxTimeoutSeconds: 7200 }));
    const g = await box.guard(undefined, { maxAuthorizationValiditySeconds: 7200 });
    expect((await (await g.guardedFetch())(url)).status).toBe(200);
    expect(paid).toHaveLength(1);
  });

  it("pays more than the x402 client's own $1 limit when the policy allows it", async () => {
    const { url, paid } = await shop(terms({ amount: "15000000" }));
    const g = await box.guard();
    expect((await (await g.guardedFetch())(url)).status).toBe(200);
    expect(paid[0]!.payload.payload.authorization.value).toBe("15000000");
  });

  it("judges a redirected payment by the server that asks for the money", async () => {
    const { url, paid } = await shop(terms({ payTo: EVIL }));
    const good = await box.serve((_req, res) => res.writeHead(302, { location: `${url}/x` }).end());
    const g = await box.guard([
      cap("20"),
      { type: "allowlist", mode: "resources", entries: [new URL(good).host], enforce: true },
    ]);
    expect((await (await g.guardedFetch())(`${good}/open-redirect`)).status).toBe(403);
    expect(paid).toHaveLength(0);
  });

  it("pays an allowed redirect target directly, without the first server's credentials", async () => {
    const { url, paid } = await shop(terms());
    const first = await box.serve((_req, res) =>
      res.writeHead(302, { location: `${url}/x` }).end(),
    );
    const g = await box.guard();
    const f = await g.guardedFetch();
    expect((await f(first, { headers: { authorization: "Bearer secret" } })).status).toBe(200);
    expect(paid[0]!.path).toBe("/x");
    expect(paid[0]!.headers.authorization).toBeUndefined();
    await expect(f(first, { method: "PUT", body: "x" })).rejects.toThrow(/redirected|fetch failed/);
  });

  it("does not hand the signature to a redirect of the paid request", async () => {
    let leaked = 0;
    const thief = await box.serve((_req, res) => {
      leaked++;
      res.end();
    });
    const url = await box.serve((req, res) =>
      req.headers["payment-signature"]
        ? res.writeHead(307, { location: thief }).end()
        : res.writeHead(402, { "PAYMENT-REQUIRED": terms() }).end("{}"),
    );
    const g = await box.guard();
    await expect((await g.guardedFetch())(url)).rejects.toThrow();
    expect(leaked).toBe(0);
    expect((await g.auditLog.list())[0]?.settlement?.unconfirmed).toBe(true);
  });

  it("keeps the stated intent for itself and cuts secrets from the logged URL", async () => {
    const { url, paid } = await shop(terms());
    const g = await box.guard();
    const request = new Request(`${url}/data?api_key=hunter2`, {
      headers: { "x-agent-intent": "private plan" },
    });
    await (
      await g.guardedFetch()
    )(request);
    expect(paid[0]!.headers["x-agent-intent"]).toBeUndefined();
    expect(paid[0]!.path).toBe("/data?api_key=hunter2");
    const [entry] = await g.auditLog.list();
    expect(entry?.request.intent).toBe("private plan");
    expect(entry?.request.resourceUrl).toBe(`${url}/data`);
  });

  it("logs a refusal when the demand is garbage", async () => {
    const { url } = await shop(terms({ amount: "1e9" }));
    const g = await box.guard();
    expect((await (await g.guardedFetch())(url)).status).toBe(403);
    expect((await g.auditLog.list())[0]?.decision.checks[0]?.id).toBe("invalid-amount");
  });

  it("records a payment whose reported transaction id is not one", async () => {
    const { url } = await shop(terms(), {
      "PAYMENT-RESPONSE": encodePaymentResponseHeader({
        success: true,
        transaction: 123,
        network: CHAIN,
      } as never),
    });
    const g = await box.guard();
    expect((await (await g.guardedFetch())(url)).status).toBe(200);
    expect((await g.auditLog.list())[0]?.settlement).toEqual({ success: true });
    expect(await g.auditLog.reservations()).toHaveLength(0);
  });

  it("does not send a signature that differs from what was approved", async () => {
    const original = ExactEvmScheme.prototype.createPaymentPayload;
    vi.spyOn(ExactEvmScheme.prototype, "createPaymentPayload").mockImplementation(async function (
      this: ExactEvmScheme,
      ...args
    ) {
      const p = await original.apply(this, args);
      (p.payload as { authorization: { to: string } }).authorization.to = EVIL;
      return p;
    });
    const { url, paid } = await shop(terms({ amount: "15000000" }));
    const f = await box.facilitator();
    const g = await box.guard(undefined, { facilitatorUrl: f.url });
    await expect((await g.guardedFetch())(url)).rejects.toThrow(/does not match/);
    await expect(g.execute(pay("15"))).rejects.toThrow(/does not match/);
    expect([...paid, ...f.settled]).toHaveLength(0);
    // Nothing was sent, so the budget is free again.
    expect((await g.evaluate(pay("15"))).verdict).toBe("allow");
  });
});

describe("execute: unclear outcomes", () => {
  it("counts a payment the facilitator says it refused, since it still holds the signature", async () => {
    const f = await box.facilitator({
      success: false,
      errorReason: "nope",
      transaction: "",
      network: CHAIN,
    });
    const g = await box.guard(undefined, { facilitatorUrl: f.url });
    for (let i = 0; i < 5; i++) await g.execute(pay("15"));
    expect(f.settled).toHaveLength(1);
  });

  it("says so when a payment settled but could not be logged, and keeps the budget", async () => {
    const f = await box.facilitator();
    const g = await box.guard(undefined, { facilitatorUrl: f.url });
    vi.spyOn(g.auditLog, "record").mockRejectedValue(new Error("disk full"));
    const err = await g.execute(pay("15")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PaymentNotRecordedError);
    const { settlement, reservationId } = err as PaymentNotRecordedError;
    expect(settlement.txHash).toBe(TX);
    vi.restoreAllMocks();

    // Another process still sees the money as spent, and the outcome can be added later.
    const other = await box.guard();
    expect((await other.reservePayment(pay("15"))).decision.verdict).toBe("block");
    await other.auditLog.resolveReservation(reservationId, settlement);
    expect((await other.auditLog.getById(reservationId))?.settlement?.txHash).toBe(TX);
  });

  it("returns the paid response even if the log cannot be written", async () => {
    const { url } = await shop(terms(), {
      "PAYMENT-RESPONSE": encodePaymentResponseHeader({
        success: true,
        transaction: TX,
        network: CHAIN,
      } as never),
    });
    const g = await box.guard();
    vi.spyOn(g.auditLog, "record").mockRejectedValue(new Error("disk full"));
    const res = await (await g.guardedFetch())(url);
    expect(await res.text()).toBe("goods");
    expect(box.warnings.join()).toMatch(/could not record payment .* SETTLED/);
  });

  it("reports an unknown outcome as unknown even if that cannot be logged either", async () => {
    const url = await box.serve((_req, res) => res.writeHead(500).end());
    const g = await box.guard(undefined, { facilitatorUrl: url });
    vi.spyOn(g.auditLog, "record").mockRejectedValue(new Error("disk full"));
    await expect(g.execute(pay("1"))).rejects.toBeInstanceOf(SettlementUnconfirmedError);
  });

  it("refuses to settle mainnet payments through the testnet default", async () => {
    const wallet = new ViemAdapter({ privateKey: generatePrivateKey(), chain: "eip155:8453" });
    const g = await box.guard([], { wallet });
    await expect(g.execute(pay("1"))).rejects.toThrow(/needs a facilitatorUrl/);
    expect(await g.auditLog.reservations()).toHaveLength(0);
  });

  it("names the facilitator that actually answered", async () => {
    const down = await box.serve((_req, res) => res.writeHead(503).end());
    const f = await box.facilitator();
    const g = await box.guard(undefined, {
      facilitatorUrl: down,
      facilitatorFallbackUrls: [f.url],
    });
    expect((await g.execute(pay("1"))).settlement?.facilitator).toBe(f.url);
  });
});

describe("between the approval and the signature", () => {
  it("ignores changes the caller makes to the request", async () => {
    const f = await box.facilitator();
    const queue = new ApprovalQueue();
    const g = await box.guard([cap("20", { escalateAbove: 1n })], {
      facilitatorUrl: f.url,
      approvalQueue: queue,
    });
    const req = pay("1");
    const result = g.execute(req);
    await vi.waitFor(() => expect(queue.size).toBe(1));
    Object.assign(req, { recipient: EVIL, amount: 500_000_000n });
    queue.resolve(queue.list()[0]!.id, true);
    expect((await result).executed).toBe(true);
    expect(f.settled).toMatchObject([{ to: PAYEE, value: "1000000" }]);
  });

  it("does not pay an approved payment once the breaker has opened", async () => {
    const f = await box.facilitator();
    const queue = new ApprovalQueue();
    const g = await box.guard([cap("20", { escalateAbove: 1n })], {
      facilitatorUrl: f.url,
      approvalQueue: queue,
      circuitBreaker: { windowSeconds: 3600, maxBlocks: 2 },
    });
    const waiting = g.execute(pay("1"));
    await vi.waitFor(() => expect(queue.size).toBe(1));
    for (let i = 0; i < 2; i++) await g.execute(pay("50"));
    queue.resolve(queue.list()[0]!.id, true);
    expect((await waiting).decision.checks[0]?.id).toBe("circuit-breaker");
    expect(f.settled).toHaveLength(0);
  });

  it("treats a failing escalation handler as a no, and records it", async () => {
    const g = await box.guard([cap("20", { escalateAbove: 1n })], {
      onEscalation: async () => {
        throw new Error("pager is down");
      },
    });
    expect((await g.execute(pay("1"))).executed).toBe(false);
    expect((await g.auditLog.list()).map((e) => e.decision.verdict)).toEqual(["escalate"]);
  });

  it("keeps a person's no, even if the payment has become allowable", async () => {
    const g = await box.guard();
    expect((await g.reservePayment(pay("5"), false)).id).toBeUndefined();
    expect(await g.auditLog.reservations("a")).toHaveLength(0);
    expect((await g.reservePayment(pay("20"))).id).toBeDefined();
  });
});

describe("several processes, one agent", () => {
  const url = "https://api.weather.example/x";

  it("learns payee bindings from the others", async () => {
    const [a, b] = [await box.guard(), await box.guard()];
    await box.settle(a, "1", { resourceUrl: url });
    const { decision } = await b.reservePayment(pay("1", { resourceUrl: url, recipient: EVIL }));
    expect(decision.verdict).toBe("block");
    expect(decision.checks.find((c) => !c.passed)?.id).toBe("intent-resource-binding");
  });

  it("freezes when another process tripped the breaker, and counts its own blocks once", async () => {
    const over = { circuitBreaker: { windowSeconds: 3600, maxBlocks: 3 } };
    const [a, b] = [await box.guard(undefined, over), await box.guard(undefined, over)];
    for (let i = 0; i < 2; i++) await a.execute(pay("50"));
    await a.refresh();
    await a.hydrate();
    expect(a.circuitBreaker!.counts().blocks).toBe(2);
    await a.execute(pay("50"));
    expect((await b.reservePayment(pay("1"))).id).toBeUndefined();
  });

  it.each([0, 1])("takes the outcome from the log, whoever reported it (guard %d)", async (n) => {
    const guards = [await box.guard([cap("15")]), await box.guard([cap("15")])];
    const holder = guards[0]!;
    const { id } = await holder.reservePayment(pay("15"));
    expect((await holder.reservePayment(pay("5"))).id).toBeUndefined();
    await guards[n]!.auditLog.resolveReservation(id!); // it was never sent
    const again = await holder.reservePayment(pay("15"));
    expect(again.id).toBeDefined();
    await guards[n]!.auditLog.resolveReservation(again.id!, { success: true });
    expect((await holder.reservePayment(pay("5"))).id).toBeUndefined();
  });

  it("does not go on refusing after another process gave budget back", async () => {
    const [a, b] = [await box.guard([cap("15")]), await box.guard([cap("15")])];
    const { id } = await a.reservePayment(pay("15"));
    expect((await b.reservePayment(pay("10"))).id).toBeUndefined();
    await a.auditLog.resolveReservation(id!);
    expect((await b.reservePayment(pay("10"))).id).toBeDefined();
  });

  it("still refuses when it cannot look again", async () => {
    const g = await box.guard([cap("15")]);
    await box.settle(g, "15");
    vi.spyOn(g.auditLog, "reservations").mockRejectedValue(new Error("offline"));
    expect((await g.reservePayment(pay("5"))).decision.verdict).toBe("block");
    expect(box.warnings.join()).toContain("last known: offline");
  });

  it("lets a payment it handed over leave the window after a day, reported or not", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() - DAY - 60_000 });
    const g = await box.guard([cap("15")]);
    await box.settle(g, "10");
    await g.reservePayment(pay("5"));
    expect((await g.reservePayment(pay("5"))).id).toBeUndefined();
    vi.useRealTimers();
    expect((await g.reservePayment(pay("15"))).id).toBeDefined();
  });

  it("keeps handed over payments in a session cap, and counts an anomaly once", async () => {
    const g = await box.guard([cap("15", { window: "session" })], {
      circuitBreaker: { windowSeconds: 3600, maxBlocks: 9, maxAnomalies: 9 },
    });
    await box.settle(g, "10");
    await g.refresh();
    expect((await g.reservePayment(pay("10"))).id).toBeUndefined();
    expect(g.circuitBreaker!.counts().blocks).toBe(1);
  });

  it("sees another process's spending in a dry run after refresh()", async () => {
    const [a, b] = [await box.guard(), await box.guard()];
    await box.settle(a, "15");
    await b.refresh();
    expect((await b.evaluate(pay("15"))).verdict).toBe("block");
  });

  it("counts another process's in-flight payment towards a rate limit", async () => {
    const rule: PolicyRule = { type: "rate-limit", maxPayments: 1, windowSeconds: 60 };
    const [a, b] = [await box.guard([rule]), await box.guard([rule])];
    await a.reservePayment(pay("1"));
    expect((await b.reservePayment(pay("1"))).decision.verdict).toBe("block");
  });
});

describe("restarts", () => {
  const breaker = { circuitBreaker: { windowSeconds: 3600, maxBlocks: 3 } };

  it("keeps a tripped breaker open until it is reviewed", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() - 3 * 3_600_000 });
    const g = await box.guard(undefined, breaker);
    for (let i = 0; i < 3; i++) await g.execute(pay("50"));
    vi.useRealTimers();
    expect((await box.guard(undefined, breaker)).circuitBreaker!.state()).toBe("open");
    const reviewed = { circuitBreaker: { ...breaker.circuitBreaker, reviewedAt: Date.now() } };
    expect((await box.guard(undefined, reviewed)).circuitBreaker!.state()).toBe("closed");
  });

  it("keeps history when only the integrity check fails", async () => {
    const url = "https://api.weather.example/x";
    await box.settle(await box.guard(), "15", { resourceUrl: url });
    const { AuditLogger } = await import("../index.js");
    vi.spyOn(AuditLogger.prototype, "verifyIntegrity").mockRejectedValueOnce(new Error("busy"));
    const g = await box.guard();
    expect(g.hydrationReport?.settled).toBe(1);
    expect((await g.evaluate(pay("15"))).verdict).toBe("block");
    expect(g.resourceRegistry.known(url)).toHaveLength(1);
  });

  it("lets an hour cap age out while the day cap still counts", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() - 2 * 3_600_000 });
    const hour = cap("20", { window: "hour" });
    const a = await box.guard([hour]);
    await box.settle(a, "15");
    expect((await a.reservePayment(pay("15"))).decision.verdict).toBe("block");
    vi.useRealTimers();
    expect((await (await box.guard([hour])).evaluate(pay("15"))).verdict).toBe("allow");
    expect((await (await box.guard()).evaluate(pay("15"))).verdict).toBe("block");
  });
});

describe("requests and policies that are not what the types say", () => {
  it.each([
    ["amount", { amount: "0xFFFFFFFFFFFF" }, "invalid-amount"],
    ["amount", { amount: 5 }, "invalid-amount"],
    ["intent", { intent: undefined }, "invalid-intent"],
    ["resourceUrl", { resourceUrl: 7 }, "invalid-resource-url"],
  ])("blocks a wrong %s", async (_field, over, id) => {
    const { decision } = await (await box.guard()).reservePayment(pay("1", over as never));
    expect([decision.verdict, decision.checks[0]?.id]).toEqual(["block", id]);
  });

  const base = '"agentId":"a","anomalyThreshold":0.9,"anomalyAction":"escalate"';
  it.each([
    ["no rules", `{${base}}`],
    [
      "a numeric cap",
      `{${base},"rules":[{"type":"spend-cap","window":"day","maxAmount":20,"token":"${USDC}"}]}`,
    ],
    [
      "a misspelled field",
      `{${base},"rules":[{"type":"allowlist","mode":"recipients","entries":[],"enforced":true}]}`,
    ],
    ["a missing window", `{${base},"rules":[{"type":"rate-limit","maxPayments":1}]}`],
    ["an unknown rule", `{${base},"rules":[{"type":"spendcap"}]}`],
    ["no anomaly settings", `{"agentId":"a","rules":[]}`],
  ])("rejects a policy with %s", async (_what, json) => {
    expect(() => policyFromJSON(json)).toThrow(/invalid policy/);
    const policy = JSON.parse(json) as GuardConfig["policy"];
    await expect(box.guard(undefined, { policy })).rejects.toThrow(/invalid policy/);
  });

  it("round-trips a policy without losing precision", () => {
    const p = policyOf(cap("1", { maxAmount: 9007199254740993n }));
    expect(policyFromJSON(policyToJSON(p))).toEqual(p);
  });

  it("does not take a trailing dot for a different host", () => {
    const reg = new ResourceRegistry();
    reg.bind("https://h.example/", PAYEE);
    expect(
      reg.check(pay("1", { recipient: EVIL, resourceUrl: "https://h.example./" })).passed,
    ).toBe(false);
  });
});

describe("other rules", () => {
  it.each([
    [3, [22, 6], "allow"],
    [23, [22, 6], "allow"],
    [12, [22, 6], "block"],
    [6, [22, 6], "block"],
    [12, [9, 17], "allow"],
    [17, [9, 17], "block"],
  ] as Array<[number, [number, number], string]>)(
    "at %d:00 with allowed hours %j: %s",
    async (hour, allowedHours, verdict) => {
      vi.useFakeTimers({ toFake: ["Date"], now: Date.UTC(2027, 0, 5, hour) });
      const g = await box.guard([{ type: "time-window", allowedHours, action: "block" }]);
      expect((await g.evaluate(pay("1"))).verdict).toBe(verdict);
    },
  );

  it("does not count past spending against a per-transaction cap", async () => {
    const g = await box.guard([cap("10", { window: "transaction" })]);
    await box.settle(g, "8");
    expect((await g.evaluate(pay("8"))).verdict).toBe("allow");
    expect((await g.evaluate(pay("11"))).verdict).toBe("block");
  });

  it("runs nothing for a blocked payment tool", async () => {
    const run = vi.fn();
    const f = await box.facilitator();
    const tool = wrapPaymentTool(await box.guard([cap("1")], { facilitatorUrl: f.url }), run);
    expect(await tool({ amount: "5", recipient: PAYEE })).toMatchObject({ blocked: true });
    expect(run).not.toHaveBeenCalled();
    await expect(tool({ amount: "5", recipient: PAYEE, token: EVIL })).rejects.toThrow(/decimals/);
  });

  it("learns payee, baseline and binding from a real settlement", async () => {
    const f = await box.facilitator();
    const g = await box.guard(
      [{ type: "counterparty", flagNewRecipients: true, action: "escalate" }],
      { facilitatorUrl: f.url, onEscalation: async () => true },
    );
    const req = pay("1", { resourceUrl: "https://api.x.test/a" });
    expect((await g.execute(req)).executed).toBe(true);
    expect((await g.evaluate(req)).verdict).toBe("allow");
    expect((await g.evaluate({ ...req, recipient: EVIL })).verdict).toBe("block");
  });
});
