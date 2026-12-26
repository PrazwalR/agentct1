import {
  copyFileSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import Database from "better-sqlite3";
import { describe, expect, it, vi } from "vitest";
import { hashEntry } from "../audit/logger.js";
import { IntegrityChain } from "../audit/chain.js";
import { PostgresAuditStore } from "../audit/postgres-store.js";
import { type LinkedRow } from "../audit/chain.js";
import type { AgentGuard } from "../index.js";
import { DAY, EVIL, cap, pay, sandbox } from "./fixtures.js";

/** Damage to the log and to the storage around it. */

const box = sandbox();
const keys = () => ({ integrityDir: join(box.dir, "keys") });

function database<T>(use: (db: Database.Database) => T): T {
  const db = new Database(box.file);
  try {
    return use(db);
  } finally {
    db.close();
  }
}

async function expectBlocked(g: AgentGuard) {
  const attempts = [await g.evaluate(pay("1")), (await g.reservePayment(pay("1"))).decision];
  for (const d of [...attempts, await g.evaluate(pay("1"))]) {
    expect(d.checks.map((c) => c.id)).toEqual(["audit-integrity"]);
  }
}

const rowHash = (r: LinkedRow) =>
  createHash("sha256")
    .update(
      JSON.stringify([
        r.id,
        r.timestamp,
        r.agent_id,
        r.request_json,
        r.decision_json,
        r.settlement_json,
        r.entry_hash,
      ]),
    )
    .digest("hex");

describe("an old entry altered", () => {
  /** A payment three days ago: outside every spend window, inside the learned history. */
  async function oldPayment() {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() - 3 * DAY });
    const g = await box.guard(undefined, keys());
    await box.settle(g, "1", { resourceUrl: "https://api.good.example/x" });
    await g.auditLog.close();
    vi.useRealTimers();
  }

  it.each(["edited", "added", "unreadable"])("%s: stays blocked, not just once", async (how) => {
    await oldPayment();
    database((db) => {
      const row = db.prepare("SELECT * FROM audit_entries").get() as Required<LinkedRow>;
      const request = { ...JSON.parse(row.request_json), recipient: EVIL };
      const hash = hashEntry(
        { ...request, amount: BigInt(request.amount) },
        JSON.parse(row.decision_json),
        JSON.parse(row.settlement_json!),
      );
      const json = JSON.stringify(request);
      if (how === "edited") {
        db.prepare("UPDATE audit_entries SET request_json = ?, entry_hash = ?").run(json, hash);
      } else if (how === "added") {
        db.prepare("INSERT INTO audit_entries VALUES ('new', ?, 'a', ?, ?, ?, ?, NULL, NULL)").run(
          row.timestamp,
          json,
          row.decision_json,
          row.settlement_json,
          hash,
        );
      } else {
        db.exec("UPDATE audit_entries SET request_json = '{'");
      }
    });
    await expectBlocked(await box.guard(undefined, keys()));
  });

  it("an unreadable one can be accepted, and does not come back", async () => {
    await oldPayment();
    database((db) => db.exec("UPDATE audit_entries SET request_json = '{'"));
    const g = await box.guard(undefined, keys());
    await expectBlocked(g);
    await g.auditLog.acceptHistory("a");
    expect((await g.reservePayment(pay("1"))).id).toBeDefined();
    expect((await (await box.guard(undefined, keys())).evaluate(pay("1"))).verdict).toBe("allow");
  });

  it("untouched and older than anything the guard reads: no false alarm", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() - 40 * DAY });
    await box.settle(await box.guard(), "15");
    vi.useRealTimers();
    expect((await (await box.guard()).evaluate(pay("15"))).verdict).toBe("allow");
  });
});

describe("links altered", () => {
  it("row and link content rewritten together, without the link's code", async () => {
    await box.settle(await box.guard(), "15");
    database((db) => {
      db.exec(`UPDATE audit_entries SET settlement_json = '{"success":false}'`);
      const row = db.prepare("SELECT * FROM audit_entries").get() as LinkedRow;
      db.prepare("UPDATE audit_chain SET row_hash = ? WHERE kind = 'entry'").run(rowHash(row));
    });
    await expectBlocked(await box.guard());
  });

  it("an acceptance forged without the key", async () => {
    await box.settle(await box.guard(undefined, keys()), "15");
    const [forged] = new IntegrityChain().adopt("a", { seq: 50, mac: "" }, [], []);
    database((db) => {
      db.exec("DELETE FROM audit_entries; DELETE FROM audit_chain");
      db.prepare(
        "INSERT INTO audit_chain VALUES (@agent_id,@seq,@kind,@ref_id,@timestamp,@row_hash,@mac)",
      ).run(forged);
    });
    await expectBlocked(await box.guard(undefined, keys()));
  });

  it("the whole database rolled back to an accepted copy", async () => {
    const a = await box.guard(undefined, keys());
    await box.settle(a, "1");
    await a.auditLog.acceptHistory("a");
    await a.auditLog.close();
    copyFileSync(box.file, `${box.file}.old`);
    const b = await box.guard(undefined, keys());
    await box.settle(b, "15");
    await b.auditLog.close();
    for (const s of ["-wal", "-shm"]) rmSync(box.file + s, { force: true });
    copyFileSync(`${box.file}.old`, box.file);
    await expectBlocked(await box.guard(undefined, keys()));
  });
});

describe("the integrity directory", () => {
  const noteFile = () => {
    const name = readdirSync(keys().integrityDir).find((f) => f.endsWith(".head"));
    return join(keys().integrityDir, name!);
  };

  it.each(["", "{", '{"seq":"1"}', "null"])(
    "a damaged note (%j) blocks until accepted",
    async (text) => {
      await box.settle(await box.guard(undefined, keys()), "1");
      writeFileSync(noteFile(), text);
      const g = await box.guard(undefined, keys());
      await expectBlocked(g);
      await g.auditLog.acceptHistory("a");
      expect((await g.evaluate(pay("1"))).verdict).toBe("allow");
      expect(JSON.parse(readFileSync(noteFile(), "utf8")).seq).toBeGreaterThan(1);
    },
  );

  it("failing to update the note does not undo a payment that was reserved", async () => {
    const g = await box.guard(undefined, keys());
    vi.spyOn(IntegrityChain.prototype, "remember").mockImplementation(() => {
      throw new Error("read-only file system");
    });
    const { id } = await g.reservePayment(pay("1"));
    await g.auditLog.resolveReservation(id!, { success: true });
    expect(await g.auditLog.reservations()).toHaveLength(0);
    expect(box.warnings.join()).toMatch(/integrity note.*read-only/);
  });

  it("keeps the key and the log private to the user, and refuses a weak key", async () => {
    await (await box.guard(undefined, keys())).reservePayment(pay("1"));
    expect(statSync(join(keys().integrityDir, "key")).mode & 0o777).toBe(0o600);
    expect(statSync(box.file).mode & 0o777).toBe(0o600);

    const weak = join(box.dir, "weak");
    mkdirSync(weak);
    writeFileSync(join(weak, "key"), "abc");
    const g = await box.guard(undefined, { integrityDir: weak });
    await expect(g.reservePayment(pay("1"))).rejects.toThrow(/too short/);
  });
});

describe("storage failures", () => {
  it("SQLite: a failed start is retried, not remembered", async () => {
    writeFileSync(box.file, "this is not a database, but it is long enough to be read as one");
    const g = await box.guard();
    await expect(g.reservePayment(pay("1"))).rejects.toThrow(/not a database/);
    rmSync(box.file);
    expect((await g.reservePayment(pay("1"))).id).toBeDefined();
  });

  /** Just enough of a pg Pool to see what is sent and to fail on demand. */
  function pool() {
    const p = {
      sent: [] as string[],
      released: [] as unknown[],
      ended: 0,
      down: false,
      failOn: "",
    };
    const query = async (q: string) => {
      p.sent.push(q.trim());
      if (p.down || (p.failOn && q.startsWith(p.failOn))) throw new Error(`down: ${q}`);
      return { rows: [] };
    };
    const client = {
      query,
      release: (err?: Error) => p.released.push(err),
      on: () => undefined,
      removeListener: () => undefined,
    };
    const fake = { query, connect: async () => client, end: async () => p.ended++ };
    return { p, store: new PostgresAuditStore(fake as never) };
  }
  const reservation = {
    id: "1",
    timestamp: 1,
    agentId: "a",
    request: pay("1"),
    decision: { verdict: "allow" as const, riskScore: 0, checks: [], reason: "" },
  };

  it("Postgres: recovers once the database is back, and leaves a borrowed pool open", async () => {
    const { p, store } = pool();
    p.down = true;
    await expect(store.list("a")).rejects.toThrow("down");
    p.down = false;
    expect(await store.list("a")).toEqual([]);
    await store.close();
    expect(p.ended).toBe(0);
  });

  it("Postgres: locks before it reads, and rolls back if admission throws", async () => {
    const { p, store } = pool();
    await store.reserve(reservation, 0, () => true);
    const tx = p.sent.slice(p.sent.indexOf("BEGIN"));
    expect(tx[1]).toMatch(/pg_advisory_xact_lock/);
    expect(tx.at(-1)).toBe("COMMIT");
    const boom = () => {
      throw new Error("boom");
    };
    await expect(store.reserve(reservation, 0, boom)).rejects.toThrow("boom");
    expect(p.sent.at(-1)).toBe("ROLLBACK");
  });

  it("Postgres: reports the first error, and drops a connection that cannot roll back", async () => {
    const { p, store } = pool();
    p.failOn = "ROLLBACK";
    const boom = () => {
      throw new Error("the real reason");
    };
    await expect(store.reserve(reservation, 0, boom)).rejects.toThrow("the real reason");
    expect(p.released.at(-1)).toBeInstanceOf(Error);
  });

  it("a refusal stands even if it cannot be logged", async () => {
    const g = await box.guard([cap("1")]);
    vi.spyOn(g.auditLog, "record").mockRejectedValue(new Error("disk full"));
    expect((await g.execute(pay("5"))).decision.verdict).toBe("block");
    expect(box.warnings.join()).toMatch(/could not record a refused payment/);
  });
});
