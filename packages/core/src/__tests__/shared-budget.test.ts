import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DataType, newDb } from "pg-mem";
import type { Pool } from "pg";
import { type Address, parseUnits } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { type AgentGuard, createGuard } from "../index.js";
import { ViemAdapter } from "../adapters/viem.js";
import { type AuditStore, SqliteAuditStore } from "../audit/store.js";
import { PostgresAuditStore } from "../audit/postgres-store.js";
import type { PaymentRequest, Policy } from "../types.js";

/**
 * Two guards on one audit store stand in for two processes of the same agent. (Real
 * parallel processes are exercised by the Python tests.)
 */

const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as Address;
const PAYEE = "0x1111111111111111111111111111111111111111" as Address;

const policy: Policy = {
  agentId: "shared",
  rules: [{ type: "spend-cap", window: "day", maxAmount: parseUnits("20", 6), token: USDC }],
  anomalyThreshold: 0.99,
  anomalyAction: "escalate",
};

function req(usd: string, agentId = "shared"): PaymentRequest {
  return {
    intent: "buy compute",
    amount: parseUnits(usd, 6),
    token: USDC,
    recipient: PAYEE,
    chain: "eip155:84532",
    agentId,
  };
}

let dir: string;
const guards: AgentGuard[] = [];
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "agentctl-"));
});
afterEach(async () => {
  for (const g of guards.splice(0)) await g.auditLog.close();
  rmSync(dir, { recursive: true, force: true });
});

async function makeGuard(
  auditStore: string | AuditStore = join(dir, "a.sqlite"),
): Promise<AgentGuard> {
  const guard = await createGuard({
    wallet: new ViemAdapter({ privateKey: generatePrivateKey() }),
    policy,
    auditStore,
  });
  guards.push(guard);
  return guard;
}

describe("budget shared through the audit store", () => {
  it("a running guard sees what another one reserved, settled, or gave back", async () => {
    const [a, b] = [await makeGuard(), await makeGuard()];

    const held = await a.reservePayment(req("15"));
    expect(held.id).toBeDefined();
    expect((await b.reservePayment(req("15"))).decision.verdict).toBe("block"); // in flight

    await b.auditLog.resolveReservation(held.id!, { success: true });
    expect((await b.reservePayment(req("15"))).decision.verdict).toBe("block"); // settled
    // 15 + 5 is exactly the cap: the reservation and its entry are not both counted.
    const rest = await b.reservePayment(req("5"));
    expect(rest.id).toBeDefined();

    await b.auditLog.resolveReservation(rest.id!); // never sent
    const again = await makeGuard();
    expect((await again.reservePayment(req("5"))).id).toBeDefined();
  });

  it("a payment abandoned by a crash counts, and stays visible, after a restart", async () => {
    await (await makeGuard()).reservePayment(req("15"));
    const restarted = await makeGuard();
    expect((await restarted.evaluate(req("15"))).verdict).toBe("block");
    expect(await restarted.auditLog.reservations("shared")).toHaveLength(1);
  });

  it("another agent's spending does not count", async () => {
    const a = await makeGuard();
    await a.reservePayment(req("15"));
    const other = await createGuard({
      wallet: new ViemAdapter({ privateKey: generatePrivateKey() }),
      policy: { ...policy, agentId: "other" },
      auditStore: join(dir, "a.sqlite"),
    });
    guards.push(other);
    expect((await other.reservePayment(req("15", "other"))).id).toBeDefined();
  });

  it("refuses a request made out to a different agent", async () => {
    const { decision, id } = await (await makeGuard()).reservePayment(req("1", "someone-else"));
    expect(id).toBeUndefined();
    expect(decision.checks[0]?.id).toBe("agent-mismatch");
  });

  it("pays nothing when the budget cannot be read", async () => {
    const store = new SqliteAuditStore(join(dir, "a.sqlite"));
    const guard = await makeGuard(store);
    store.reserve = async () => {
      throw new Error("database is locked");
    };
    await expect(guard.execute(req("1"))).rejects.toThrow("database is locked");
  });

  it("an outcome can only be recorded once", async () => {
    const guard = await makeGuard();
    const { id } = await guard.reservePayment(req("1"));
    await guard.auditLog.resolveReservation(id!, { success: true });
    await expect(guard.auditLog.resolveReservation(id!)).rejects.toThrow(/already reported/);
  });

  it("works on Postgres (pg-mem, which has no real locking)", async () => {
    const db = newDb();
    const fn = (name: string, arg: DataType, returns: DataType) =>
      db.public.registerFunction({ name, args: [arg], returns, implementation: () => 1 });
    fn("hashtext", DataType.text, DataType.integer);
    fn("pg_advisory_xact_lock", DataType.integer, DataType.integer);
    const { Pool: MemPool } = db.adapters.createPg();
    const guard = await makeGuard(new PostgresAuditStore(new MemPool() as unknown as Pool));

    const { id } = await guard.reservePayment(req("15"));
    expect((await guard.reservePayment(req("15"))).decision.verdict).toBe("block");
    await guard.auditLog.resolveReservation(id!, { success: true });
    expect(await guard.auditLog.reservations()).toHaveLength(0);
    expect(await guard.auditLog.list()).toHaveLength(2);
  });
});
