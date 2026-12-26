import { beforeEach, describe, expect, it } from "vitest";
import { DataType, newDb } from "pg-mem";
import { parseUnits, type Address } from "viem";
import pg, { type Pool } from "pg";
import { PostgresAuditStore } from "../audit/postgres-store.js";
import { AuditLogger } from "../audit/logger.js";
import type { PaymentRequest, PolicyDecision } from "../types.js";
import { cap, pay, sandbox } from "./fixtures.js";

const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as Address;
const okDecision: PolicyDecision = { verdict: "allow", riskScore: 0, checks: [], reason: "ok" };

function mkReq(i: number): PaymentRequest {
  return {
    intent: "buy data",
    amount: parseUnits("0.10", 6) + BigInt(i),
    token: USDC,
    recipient: `0x${(i + 1).toString(16).padStart(40, "0")}` as Address,
    chain: "eip155:84532",
    agentId: "a",
  };
}

/** pg-mem has no advisory locks; stub them (it is single-connection anyway). */
function inMemoryPool(): Pool {
  const db = newDb();
  const stub = (name: string, arg: DataType) =>
    db.public.registerFunction({
      name,
      args: [arg],
      returns: DataType.integer,
      implementation: () => 1,
    });
  stub("hashtext", DataType.text);
  stub("pg_advisory_xact_lock", DataType.integer);
  const { Pool } = db.adapters.createPg();
  return new Pool() as unknown as Pool;
}

describe("postgres audit store (pg-mem)", () => {
  it("records, lists in order, round-trips bigint amounts", async () => {
    const log = new AuditLogger(new PostgresAuditStore(inMemoryPool()));
    await log.record(mkReq(0), okDecision);
    await log.record(mkReq(1), { ...okDecision, verdict: "block", reason: "nope" });

    const all = await log.list();
    expect(all.length).toBe(2);
    expect(all[0]?.request.amount).toBe(parseUnits("0.10", 6));
    expect(all[1]?.decision.verdict).toBe("block");

    const byAgent = await log.list({ agentId: "a" });
    expect(byAgent.length).toBe(2);
    await log.close();
  });
});

/**
 * Against a real server, for what pg-mem gets wrong (`= ANY` on an indexed column) or
 * does not have (locks). Set TEST_POSTGRES_URL to an empty, disposable database.
 */
const url = process.env.TEST_POSTGRES_URL;
describe.skipIf(!url)("postgres audit store (real server)", () => {
  const box = sandbox();
  beforeEach(async () => {
    const pool = new pg.Pool({ connectionString: url });
    await pool.query("DROP TABLE IF EXISTS audit_entries, payment_reservations, audit_chain");
    await pool.end();
  });

  it("marks, finds and releases a batch", async () => {
    const store = new PostgresAuditStore(url!);
    const log = new AuditLogger(store);
    const ids = [];
    for (let i = 0; i < 3; i++) ids.push((await log.record(mkReq(i), okDecision)).id);
    await store.markBatched(ids.slice(0, 2), 0, "0xroot");
    expect((await store.unbatched()).map((e) => e.id)).toEqual(ids.slice(2));
    expect((await store.entriesInBatch(0)).map((e) => e.id)).toEqual(ids.slice(0, 2));
    expect(await store.anchoredBatches()).toEqual([[0, "0xroot"]]);
    expect((await store.getById(ids[0]!))?.batchIndex).toBe(0);
    expect(await store.releaseBatch(0)).toBe(2);
    expect(await store.unbatched()).toHaveLength(3);
    await log.close();
  });

  it("holds a cap across connections that race for it", async () => {
    const guards = await Promise.all(
      Array.from({ length: 8 }, () => box.guard([cap("15")], { auditStore: url })),
    );
    const results = await Promise.all(guards.map((g) => g.reservePayment(pay("5"))));
    expect(results.filter((r) => r.id)).toHaveLength(3);
    const id = results.find((r) => r.id)!.id!;
    await guards[0]!.auditLog.resolveReservation(id);
    // Winner or loser of the race, each guard sees that there is room for exactly one.
    const second = await Promise.all(guards.map((g) => g.reservePayment(pay("5"))));
    expect(second.filter((r) => r.id)).toHaveLength(1);
  });

  it("blocks when a row is altered behind its back", async () => {
    await box.settle(await box.guard([cap("15")], { auditStore: url }), "15");
    const pool = new pg.Pool({ connectionString: url });
    await pool.query("DELETE FROM audit_entries");
    await pool.end();
    const g = await box.guard([cap("15")], { auditStore: url });
    expect((await g.reservePayment(pay("1"))).decision.checks[0]?.id).toBe("audit-integrity");
  });
});
