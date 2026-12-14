import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { DataType, newDb } from "pg-mem";
import type { Pool } from "pg";
import { type Address, parseUnits } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { type AgentGuard, createGuard } from "../index.js";
import { ViemAdapter } from "../adapters/viem.js";
import { IntegrityChain } from "../audit/chain.js";
import { AuditLogger } from "../audit/logger.js";
import { PostgresAuditStore } from "../audit/postgres-store.js";
import type { AuditStore } from "../audit/store.js";
import type { PaymentRequest, Policy } from "../types.js";

/** The attacker here can write to the audit database, and wants the daily cap back. */

const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as Address;
const PAYEE = "0x1111111111111111111111111111111111111111" as Address;
const DAY = 86_400_000;

const policy: Policy = {
  agentId: "a",
  rules: [{ type: "spend-cap", window: "day", maxAmount: parseUnits("20", 6), token: USDC }],
  anomalyThreshold: 0.99,
  anomalyAction: "escalate",
};

function req(usd: string): PaymentRequest {
  return {
    intent: "buy compute",
    amount: parseUnits(usd, 6),
    token: USDC,
    recipient: PAYEE,
    chain: "eip155:84532",
    agentId: "a",
  };
}

let dir: string;
let file: string;
const guards: AgentGuard[] = [];
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "agentctl-"));
  file = join(dir, "a.sqlite");
  vi.spyOn(console, "warn").mockImplementation(() => undefined);
});
afterEach(async () => {
  for (const g of guards.splice(0)) await g.auditLog.close();
  rmSync(dir, { recursive: true, force: true });
  vi.restoreAllMocks();
});

async function guard(integrityDir?: string, auditStore: string | AuditStore = file) {
  const g = await createGuard({
    wallet: new ViemAdapter({ privateKey: generatePrivateKey() }),
    policy,
    auditStore,
    integrityDir,
  });
  guards.push(g);
  return g;
}

/** Spend 15 of the 20 cap, then close, as a process that exited. */
async function spend(integrityDir?: string, settle = true) {
  const g = await guard(integrityDir);
  const { id } = await g.reservePayment(req("15"));
  if (settle) await g.auditLog.resolveReservation(id!, { success: true });
  await g.auditLog.close();
}

function sql(...statements: string[]) {
  const db = new Database(file);
  for (const s of statements) db.exec(s);
  db.close();
}

async function expectAltered(g: AgentGuard, detail: RegExp) {
  for (const d of [await g.evaluate(req("1")), (await g.reservePayment(req("1"))).decision]) {
    expect(d.verdict).toBe("block");
    expect(d.checks.map((c) => c.id)).toEqual(["audit-integrity"]);
    expect(d.reason).toMatch(detail);
  }
}

describe("an altered audit log blocks payments", () => {
  const attacks: Array<[string, boolean, string, RegExp]> = [
    [
      "entry moved out of today",
      true,
      `UPDATE audit_entries SET timestamp = timestamp - ${3 * DAY}`,
      /deleted or moved/,
    ],
    [
      "entry timestamp nudged",
      true,
      "UPDATE audit_entries SET timestamp = timestamp + 1",
      /was edited/,
    ],
    ["entry deleted", true, "DELETE FROM audit_entries", /deleted or moved/],
    [
      "entry given to another agent",
      true,
      "UPDATE audit_entries SET agent_id = 'b'",
      /deleted or moved/,
    ],
    [
      "settlement flipped",
      true,
      `UPDATE audit_entries SET settlement_json = '{"success":false}'`,
      /was edited/,
    ],
    ["reservation deleted", false, "DELETE FROM payment_reservations", /deleted or moved/],
    [
      "reservation aged",
      false,
      `UPDATE payment_reservations SET timestamp = timestamp - ${3 * DAY}`,
      /was edited/,
    ],
    [
      "newest link removed with its row",
      true,
      "DELETE FROM audit_entries; DELETE FROM audit_chain WHERE seq = 2",
      /reservation .* deleted/,
    ],
    ["oldest link removed", true, "DELETE FROM audit_chain WHERE seq = 1", /start of the history/],
    [
      "entry forged",
      true,
      `INSERT INTO audit_entries SELECT 'forged', timestamp, agent_id, request_json, decision_json,
         settlement_json, entry_hash, batch_index, batch_root FROM audit_entries`,
      /added outside/,
    ],
  ];

  it.each(attacks)("%s", async (_name, settled, attack, detail) => {
    await spend(undefined, settled);
    sql(attack);
    await expectAltered(await guard(), detail);
  });

  it("a guard that is already running notices at its next payment", async () => {
    const g = await guard();
    const { id } = await g.reservePayment(req("15"));
    await g.auditLog.resolveReservation(id!, { success: true });
    sql("DELETE FROM audit_entries", "DELETE FROM audit_chain");
    expect((await g.reservePayment(req("1"))).decision.checks[0]?.id).toBe("audit-integrity");
  });

  it("works again once accepted, with whatever the log then says", async () => {
    await spend();
    const g = await guard();
    sql("UPDATE audit_entries SET timestamp = timestamp - 1");
    await expect(g.reservePayment(req("1"))).resolves.toMatchObject({
      decision: { verdict: "block" },
    });
    const operator = new AuditLogger(file);
    await operator.acceptHistory("a");
    await operator.close();
    expect((await g.evaluate(req("1"))).verdict).toBe("allow"); // the same, running guard
    expect((await g.reservePayment(req("15"))).decision.verdict).toBe("block"); // still 15 spent
    expect((await (await guard()).reservePayment(req("5"))).id).toBeDefined();
  });

  it("adopts a log from before links existed, and protects it from then on", async () => {
    await spend();
    sql("DROP TABLE audit_chain");
    const g = await guard();
    expect((await g.reservePayment(req("15"))).decision.checks[0]?.id).not.toBe("audit-integrity");
    expect((await g.reservePayment(req("1"))).id).toBeDefined();
    sql("DELETE FROM audit_entries");
    await expectAltered(await guard(), /deleted or moved/);
  });

  it("anchoring tags are not an alteration", async () => {
    await spend();
    sql("UPDATE audit_entries SET batch_index = 0, batch_root = '0xabc'");
    expect((await (await guard()).evaluate(req("1"))).verdict).toBe("allow");
  });
});

describe("with an integrity directory", () => {
  const keys = () => join(dir, "keys");

  it("stays quiet while nothing is altered, across restarts", async () => {
    await spend(keys());
    const g = await guard(keys());
    expect((await g.reservePayment(req("5"))).id).toBeDefined();
    expect((await (await guard(keys())).evaluate(req("1"))).verdict).toBe("block"); // the cap
    expect(await g.auditLog.verifyIntegrity("a")).toBeUndefined();
  });

  it("detects a wiped database", async () => {
    await spend(keys());
    sql("DELETE FROM audit_entries", "DELETE FROM audit_chain");
    await expectAltered(await guard(keys()), /older than the last state/);
  });

  it("detects an older copy of the database put back, even after more payments", async () => {
    const seed = await guard(keys());
    await seed.reservePayment(req("1"));
    await seed.auditLog.close();
    copyFileSync(file, `${file}.old`);
    await spend(keys());
    for (const s of ["-wal", "-shm"]) rmSync(file + s, { force: true });
    copyFileSync(`${file}.old`, file);
    await expectAltered(await guard(keys()), /older than the last state/);
    // Blocked attempts are logged; they must not make the alteration look current.
    const g = await guard(keys());
    await g.auditLog.record(req("1"), await g.evaluate(req("1")));
    await expectAltered(await guard(keys()), /older than the last state/);

    await g.auditLog.acceptHistory("a");
    expect((await (await guard(keys())).evaluate(req("1"))).verdict).toBe("allow");
  });

  it("detects links rebuilt without the key", async () => {
    await spend(keys());
    sql("DELETE FROM audit_entries", "DELETE FROM audit_chain");
    const [link] = new IntegrityChain().adopt("a", { seq: 50, mac: "" }, [], []);
    const db = new Database(file);
    db.prepare(
      `INSERT INTO audit_chain VALUES (@agent_id, @seq, @kind, @ref_id, @timestamp, @row_hash, @mac)`,
    ).run(link);
    db.close();
    expect((await (await guard(keys())).evaluate(req("1"))).checks[0]?.id).toBe("audit-integrity");
  });
});

describe("postgres", () => {
  it("detects an edit, blocks, and recovers on acceptance", async () => {
    // Two stores each create the schema; pg-mem needs this to accept the second.
    const mem = newDb({ noAstCoverageCheck: true });
    for (const [name, arg] of [
      ["hashtext", DataType.text],
      ["pg_advisory_xact_lock", DataType.integer],
    ] as const) {
      mem.public.registerFunction({
        name,
        args: [arg],
        returns: DataType.integer,
        implementation: () => 1,
      });
    }
    const { Pool: MemPool } = mem.adapters.createPg();
    const pool = new MemPool() as unknown as Pool;
    const open = () => guard(join(dir, "keys"), new PostgresAuditStore(pool, join(dir, "keys")));

    const g = await open();
    const { id } = await g.reservePayment(req("15"));
    await g.auditLog.resolveReservation(id!, { success: true });
    expect((await (await open()).evaluate(req("5"))).verdict).toBe("allow");
    await pool.query("UPDATE audit_entries SET timestamp = timestamp - 1");
    await expectAltered(await open(), /was edited/);
    // A running guard looks at the log when it reserves; from then on it knows.
    expect((await g.reservePayment(req("1"))).decision.checks[0]?.id).toBe("audit-integrity");
    await expectAltered(g, /was edited/);
    await g.auditLog.acceptHistory("a");
    expect((await g.reservePayment(req("5"))).id).toBeDefined();
    guards.length = 0;
    await pool.end();
  });
});
