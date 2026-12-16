import { afterEach, describe, expect, it, vi } from "vitest";
import { type Server, request } from "node:http";
import type { AddressInfo } from "node:net";
import { parseUnits, type Address } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { ApprovalQueue, ViemAdapter, createGuard, type Policy } from "@agentctl/core";
import { serveControlPlane, type ServeOptions } from "../index.js";

const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as Address;
const A = "0x1111111111111111111111111111111111111111" as Address;
const B = "0x2222222222222222222222222222222222222222" as Address;

const policy: Policy = {
  agentId: "a",
  anomalyThreshold: 0.8,
  anomalyAction: "escalate",
  rules: [{ type: "allowlist", mode: "recipients", entries: [A.toLowerCase()], enforce: true }],
};

const openServers: Server[] = [];
afterEach(() => {
  for (const s of openServers) {
    s.closeAllConnections();
    s.close();
  }
  vi.restoreAllMocks();
  openServers.length = 0;
});

async function boot(serveOpts: ServeOptions = {}) {
  const queue = new ApprovalQueue();
  const guard = await createGuard({
    wallet: new ViemAdapter({ privateKey: generatePrivateKey() }),
    policy,
    auditStore: ":memory:",
    approvalQueue: queue,
    circuitBreaker: { windowSeconds: 60, maxBlocks: 2 },
  });
  const server = await serveControlPlane(guard, { port: 0, ...serveOpts });
  openServers.push(server);
  const { port } = server.address() as AddressInfo;
  return { guard, queue, base: `http://127.0.0.1:${port}` };
}

describe("control plane", () => {
  it("serves /health and evaluates a payment (blocks non-allowlisted)", async () => {
    const { base } = await boot();
    expect(await (await fetch(`${base}/health`)).json()).toEqual({ status: "ok" });

    const res = await fetch(`${base}/evaluate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        request: {
          intent: "x",
          amount: parseUnits("1", 6).toString(),
          token: USDC,
          recipient: B,
          chain: "eip155:84532",
        },
      }),
    });
    const { decision } = (await res.json()) as { decision: { verdict: string } };
    expect(decision.verdict).toBe("block");
  });

  it("lists and resolves pending approvals", async () => {
    const { queue, base } = await boot();
    const pending = queue.enqueue(
      {
        intent: "x",
        amount: parseUnits("15", 6),
        token: USDC,
        recipient: A,
        chain: "eip155:84532",
        agentId: "a",
      },
      { verdict: "escalate", riskScore: 0.5, checks: [], reason: "" },
      60,
    );

    const list = (await (await fetch(`${base}/approvals`)).json()) as {
      pending: Array<{ id: string }>;
    };
    expect(list.pending.length).toBe(1);

    const resolved = (await (
      await fetch(`${base}/approvals/${list.pending[0]!.id}/approve`, { method: "POST" })
    ).json()) as { resolved: boolean };
    expect(resolved.resolved).toBe(true);
    await expect(pending).resolves.toBe(true);
  });

  it("reports and resets the circuit breaker", async () => {
    const { guard, base } = await boot();
    guard.circuitBreaker!.record("block", false);
    guard.circuitBreaker!.record("block", false); // trips (maxBlocks: 2)

    const open = (await (await fetch(`${base}/breaker`)).json()) as { state: string };
    expect(open.state).toBe("open");

    await fetch(`${base}/breaker/reset`, { method: "POST" });
    const closed = (await (await fetch(`${base}/breaker`)).json()) as { state: string };
    expect(closed.state).toBe("closed");
  });

  it("enforces the bearer token on protected routes, but /health stays open", async () => {
    const { base } = await boot({ token: "secret" });

    // /health is exempt by design — orchestrator liveness probes can't send headers.
    expect((await fetch(`${base}/health`)).status).toBe(200);

    expect((await fetch(`${base}/breaker`)).status).toBe(401);
    const ok = await fetch(`${base}/breaker`, { headers: { authorization: "Bearer secret" } });
    expect(ok.status).toBe(200);
  });

  it("rate-limits a client after the configured max, but never /health", async () => {
    const { base } = await boot({ rateLimit: { windowMs: 60_000, max: 3 } });

    for (let i = 0; i < 3; i++) {
      expect((await fetch(`${base}/breaker`)).status).toBe(200);
    }
    expect((await fetch(`${base}/breaker`)).status).toBe(429);

    // /health bypasses the limiter entirely, even once the client is capped.
    expect((await fetch(`${base}/health`)).status).toBe(200);
  });

  it("rateLimit: false disables the limiter", async () => {
    const { base } = await boot({ rateLimit: false });
    for (let i = 0; i < 10; i++) {
      expect((await fetch(`${base}/breaker`)).status).toBe(200);
    }
  });

  const payment = {
    intent: "x",
    amount: "1000000",
    token: USDC,
    recipient: A,
    chain: "eip155:84532",
  };
  const evaluate = (base: string, body: unknown) =>
    fetch(`${base}/evaluate`, {
      method: "POST",
      body: typeof body === "string" ? body : JSON.stringify(body),
    });

  it.each([
    ["broken JSON", "{", 400],
    ["no body", "", 400],
    ["an array", "[]", 400],
    ["a hex amount", { ...payment, amount: "0xff" }, 400],
    ["a fractional amount", { ...payment, amount: 1.5 }, 400],
    ["a missing amount", { ...payment, amount: undefined }, 400],
    ["a numeric recipient", { ...payment, recipient: 5 }, 400],
    ["a huge body", { ...payment, intent: "x".repeat(70_000) }, 413],
  ])("rejects %s", async (_what, body, status) => {
    const { base } = await boot();
    expect((await evaluate(base, body)).status).toBe(status);
  });

  it("accepts a whole number and lets the guard judge the addresses", async () => {
    const { base } = await boot();
    const ok = await (await evaluate(base, { ...payment, amount: 5 })).json();
    expect(ok).toMatchObject({ decision: { verdict: "allow" } });
    const bad = await (await evaluate(base, { ...payment, recipient: "nonsense" })).json();
    expect(bad).toMatchObject({ decision: { verdict: "block" } });
  });

  it("hides internal errors and reports the log as not ready", async () => {
    const { guard, base } = await boot();
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect((await fetch(`${base}/ready`)).status).toBe(200);
    vi.spyOn(guard.auditLog, "reservations").mockRejectedValue(new Error("secret path"));
    expect((await fetch(`${base}/ready`)).status).toBe(503);
    const res = await evaluate(base, payment);
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain("secret path");
  });

  it("sees what other processes spent before it answers", async () => {
    const { guard, base } = await boot();
    const refresh = vi.spyOn(guard, "refresh");
    await evaluate(base, payment);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  /** fetch() does not let a caller set Host. */
  const statusWith = (base: string, headers: Record<string, string>) =>
    new Promise<number | undefined>((resolve, reject) => {
      const req = request(`${base}/approvals`, { headers }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on("error", reject).end();
    });

  it("keeps web pages out when there is no token", async () => {
    const { base } = await boot();
    expect(await statusWith(base, { origin: "https://evil.example" })).toBe(403);
    expect(await statusWith(base, { origin: "null" })).toBe(403);
    expect(await statusWith(base, { host: "evil.example:8787" })).toBe(403);
    expect(await statusWith(base, { host: "127.evil.example" })).toBe(403);
    expect(await statusWith(base, { host: "localhost:8787" })).toBe(200);
    expect(await statusWith(base, { host: "[::1]:8787" })).toBe(200);
  });

  it("accepts any host name when there is a token", async () => {
    const { base } = await boot({ token: "secret" });
    const headers = { host: "agentctl.internal", authorization: "Bearer secret" };
    expect(await statusWith(base, headers)).toBe(200);
    expect(await statusWith(base, { ...headers, authorization: "Bearer secre" })).toBe(401);
  });

  it("refuses to listen beyond this machine without a token", async () => {
    await expect(boot({ host: "0.0.0.0" })).rejects.toThrow(/without a token/);
    await expect(boot({ host: "::" })).rejects.toThrow(/without a token/);
    await expect(boot({ host: "0.0.0.0", token: "secret" })).resolves.toBeDefined();
  });

  it("reports a port that is taken", async () => {
    const { base } = await boot();
    await expect(boot({ port: Number(new URL(base).port) })).rejects.toThrow(/EADDRINUSE/);
  });
});
