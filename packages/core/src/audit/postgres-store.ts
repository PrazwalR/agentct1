import type { Pool as PgPool, PoolClient } from "pg";
import type { AuditEntry } from "../types.js";
import { type ChainLink, IntegrityChain } from "./chain.js";
import {
  type AuditRow,
  type AuditStore,
  type PaymentReservation,
  type ReservationRow,
  type SpendState,
  type StoredEntry,
  batchIndexOf,
  entryToRow,
  reservationToRow,
  rowToEntry,
  rowToReservation,
} from "./store.js";

// Sent as one simple query, so it runs as one transaction and the lock covers all of
// it. IF NOT EXISTS alone is not safe when several processes start at the same time.
const PG_SCHEMA = `
SELECT pg_advisory_xact_lock(hashtext('agentctl:schema'));
CREATE TABLE IF NOT EXISTS audit_entries (
  seq           BIGSERIAL,
  id            TEXT PRIMARY KEY,
  timestamp     BIGINT NOT NULL,
  agent_id      TEXT NOT NULL,
  request_json  TEXT NOT NULL,
  decision_json TEXT NOT NULL,
  settlement_json TEXT,
  entry_hash    TEXT NOT NULL,
  batch_index   INTEGER,
  batch_root    TEXT
);
ALTER TABLE audit_entries ADD COLUMN IF NOT EXISTS batch_root TEXT;
CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_entries(agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_batch ON audit_entries(batch_index);
CREATE INDEX IF NOT EXISTS idx_audit_agent_ts ON audit_entries(agent_id, timestamp);
CREATE TABLE IF NOT EXISTS payment_reservations (
  id            TEXT PRIMARY KEY,
  timestamp     BIGINT NOT NULL,
  agent_id      TEXT NOT NULL,
  request_json  TEXT NOT NULL,
  decision_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_chain (
  agent_id      TEXT NOT NULL,
  seq           BIGINT NOT NULL,
  kind          TEXT NOT NULL,
  ref_id        TEXT NOT NULL,
  timestamp     BIGINT NOT NULL,
  row_hash      TEXT NOT NULL,
  mac           TEXT NOT NULL,
  PRIMARY KEY (agent_id, seq)
);
`;

/**
 * Postgres-backed audit store for multi-agent operators. `pg` is an optional
 * peer dependency of @agentctl/core — it's dynamically imported here so that
 * consumers who only use the default SQLite store never pay to resolve it.
 */
export class PostgresAuditStore implements AuditStore {
  private pool?: PgPool;
  private initialized?: Promise<void>;
  private readonly chain: IntegrityChain;

  /** Accepts a connection string, or an already-constructed Pool (e.g. pg-mem in tests). */
  constructor(
    private readonly connection: string | PgPool,
    integrityDir = process.env.AGENTCTL_INTEGRITY_DIR || undefined,
  ) {
    this.chain = new IntegrityChain(integrityDir);
  }

  private async ensurePool(): Promise<PgPool> {
    if (this.pool) return this.pool;
    if (typeof this.connection === "string") {
      const pg = await import("pg");
      this.pool = new pg.default.Pool({ connectionString: this.connection });
    } else {
      this.pool = this.connection;
    }
    return this.pool;
  }

  /** Ensure the pool exists and the schema is created; returns the ready pool. */
  private async ready(): Promise<PgPool> {
    if (!this.initialized) {
      this.initialized = this.ensurePool()
        .then((pool) => pool.query(PG_SCHEMA))
        .then(() => undefined);
    }
    await this.initialized;
    // Safe: ensurePool() always sets this.pool before the schema query above resolves.
    return this.pool!;
  }

  /** Run `fn` in a transaction on one connection, rolling back if it throws. */
  private async tx<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await (await this.ready()).connect();
    try {
      await client.query("BEGIN");
      const out = await fn(client);
      await client.query("COMMIT");
      return out;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * As tx(), with every other writer for this agent locked out until it ends. The
   * reads inside then see everything committed before it.
   */
  private lockedTx<T>(agentId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
    return this.tx(async (client) => {
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [agentId]);
      return fn(client);
    });
  }

  async insert(entry: AuditEntry): Promise<void> {
    const link = await this.lockedTx(entry.agentId, async (client) => {
      await this.adoptOldLog(client, entry.agentId);
      const r = entryToRow(entry);
      await client.query(
        `INSERT INTO audit_entries
         (id, timestamp, agent_id, request_json, decision_json, settlement_json, entry_hash, batch_index)
         VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)`,
        [
          r.id,
          r.timestamp,
          r.agent_id,
          r.request_json,
          r.decision_json,
          r.settlement_json,
          r.entry_hash,
        ],
      );
      await client.query("DELETE FROM payment_reservations WHERE id = $1", [entry.id]);
      const last = await this.lastLink(client, entry.agentId);
      const next = this.chain.next(entry.agentId, last, "entry", r);
      await this.append(client, [next]);
      return next;
    });
    this.chain.wrote(link);
    await this.remember(entry.agentId);
  }

  async reserve(
    res: PaymentReservation,
    sinceMs: number,
    admit: (state: SpendState) => boolean,
  ): Promise<boolean> {
    const link = await this.lockedTx(res.agentId, async (client) => {
      const fault = await this.checkLog(client, res.agentId, sinceMs);
      const state = {
        entries: (await this.entryRows(client, res.agentId, sinceMs)).map(rowToEntry),
        reservations: (await this.reservationRows(client, res.agentId)).map(rowToReservation),
        fault,
      };
      if (!admit(state)) return undefined;
      const r = reservationToRow(res);
      await client.query(
        `INSERT INTO payment_reservations (id, timestamp, agent_id, request_json, decision_json)
         VALUES ($1, $2, $3, $4, $5)`,
        [r.id, r.timestamp, r.agent_id, r.request_json, r.decision_json],
      );
      const last = await this.lastLink(client, res.agentId);
      const next = this.chain.next(res.agentId, last, "reserve", r);
      await this.append(client, [next]);
      return next;
    });
    if (!link) return false;
    this.chain.wrote(link);
    await this.remember(res.agentId);
    return true;
  }

  async verifyIntegrity(agentId: string, sinceMs: number): Promise<string | undefined> {
    const fault = await this.lockedTx(agentId, (c) => this.checkLog(c, agentId, sinceMs));
    if (!fault) await this.remember(agentId);
    return fault;
  }

  async acceptHistory(agentId: string): Promise<void> {
    await this.lockedTx(agentId, (c) => this.adopt(c, agentId));
    await this.remember(agentId, true);
  }

  // ── integrity links; callers hold the agent's lock. See SqliteAuditStore. ──

  private async checkLog(
    client: PoolClient,
    agentId: string,
    sinceMs: number,
  ): Promise<string | undefined> {
    await this.adoptOldLog(client, agentId);
    const fresh = await client.query(
      "SELECT * FROM audit_chain WHERE agent_id = $1 AND seq >= $2 ORDER BY seq",
      [agentId, this.chain.loadFrom(agentId)],
    );
    return this.chain.check(
      agentId,
      (fresh.rows as ChainLink[]).map(toLink),
      await this.entryRows(client, agentId, sinceMs),
      await this.reservationRows(client, agentId),
      sinceMs,
    );
  }

  private async adoptOldLog(client: PoolClient, agentId: string): Promise<void> {
    if (this.chain.loadFrom(agentId) > 0 || this.chain.remembered(agentId)) return;
    if (await this.lastLink(client, agentId)) return;
    const any = await client.query("SELECT id FROM audit_entries WHERE agent_id = $1 LIMIT 1", [
      agentId,
    ]);
    if (any.rows.length > 0) await this.adopt(client, agentId);
  }

  private async adopt(client: PoolClient, agentId: string): Promise<void> {
    await this.append(
      client,
      this.chain.adopt(
        agentId,
        await this.lastLink(client, agentId),
        await this.entryRows(client, agentId, 0),
        await this.reservationRows(client, agentId),
      ),
    );
  }

  private async lastLink(client: PoolClient, agentId: string): Promise<ChainLink | undefined> {
    const res = await client.query(
      "SELECT * FROM audit_chain WHERE agent_id = $1 ORDER BY seq DESC LIMIT 1",
      [agentId],
    );
    const row = res.rows[0] as ChainLink | undefined;
    return row && toLink(row);
  }

  private async append(client: PoolClient, links: ChainLink[]): Promise<void> {
    for (const l of links) {
      await client.query(
        `INSERT INTO audit_chain (agent_id, seq, kind, ref_id, timestamp, row_hash, mac)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [l.agent_id, l.seq, l.kind, l.ref_id, l.timestamp, l.row_hash, l.mac],
      );
    }
  }

  private async remember(agentId: string, accepted = false): Promise<void> {
    if (!this.chain.remembers) return;
    await this.lockedTx(agentId, async (client) => {
      const before = this.chain.remembered(agentId);
      const still =
        !before ||
        (
          await client.query(
            "SELECT seq FROM audit_chain WHERE agent_id = $1 AND seq = $2 AND mac = $3",
            [agentId, before.seq, before.mac],
          )
        ).rows.length > 0;
      const last = await this.lastLink(client, agentId);
      if (last && (accepted || still)) this.chain.remember(agentId, last);
    });
  }

  private async entryRows(
    db: PgPool | PoolClient,
    agentId: string,
    sinceMs: number,
  ): Promise<AuditRow[]> {
    const res = await db.query(
      "SELECT * FROM audit_entries WHERE agent_id = $1 AND timestamp >= $2 ORDER BY timestamp, seq",
      [agentId, sinceMs],
    );
    return res.rows as AuditRow[];
  }

  private async reservationRows(
    db: PgPool | PoolClient,
    agentId: string,
  ): Promise<ReservationRow[]> {
    const res = await db.query(
      "SELECT * FROM payment_reservations WHERE agent_id = $1 ORDER BY timestamp",
      [agentId],
    );
    return res.rows as ReservationRow[];
  }

  async reservations(agentId?: string): Promise<PaymentReservation[]> {
    const pool = await this.ready();
    const rows = agentId
      ? await this.reservationRows(pool, agentId)
      : ((await pool.query("SELECT * FROM payment_reservations ORDER BY timestamp"))
          .rows as ReservationRow[]);
    return rows.map(rowToReservation);
  }

  async list(agentId?: string): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = agentId
      ? await pool.query("SELECT * FROM audit_entries WHERE agent_id = $1 ORDER BY seq", [agentId])
      : await pool.query("SELECT * FROM audit_entries ORDER BY seq");
    return (res.rows as AuditRow[]).map(rowToEntry);
  }

  async listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]> {
    return (await this.entryRows(await this.ready(), agentId, sinceMs)).map(rowToEntry);
  }

  async getById(id: string): Promise<StoredEntry | undefined> {
    const pool = await this.ready();
    const res = await pool.query("SELECT * FROM audit_entries WHERE id = $1", [id]);
    const row = res.rows[0] as AuditRow | undefined;
    return row ? { entry: rowToEntry(row), batchIndex: batchIndexOf(row) } : undefined;
  }

  async unbatched(): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = await pool.query(
      "SELECT * FROM audit_entries WHERE batch_index IS NULL ORDER BY seq",
    );
    return (res.rows as AuditRow[]).map(rowToEntry);
  }

  async markBatched(ids: string[], batchIndex: number, batchRoot: string): Promise<void> {
    const pool = await this.ready();
    // Atomic: a crash mid-loop after the on-chain commit must not leave a split
    // batch (some rows tagged, some NULL) that can never be proven again.
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      for (const id of ids) {
        await client.query(
          "UPDATE audit_entries SET batch_index = $1, batch_root = $2 WHERE id = $3",
          [batchIndex, batchRoot, id],
        );
      }
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async anchoredBatches(): Promise<Array<[number, string]>> {
    const pool = await this.ready();
    const res = await pool.query(
      "SELECT DISTINCT batch_index, batch_root FROM audit_entries " +
        "WHERE batch_index IS NOT NULL AND batch_root IS NOT NULL ORDER BY batch_index",
    );
    return (res.rows as Array<{ batch_index: number; batch_root: string }>).map((r) => [
      Number(r.batch_index),
      r.batch_root,
    ]);
  }

  async releaseBatch(batchIndex: number): Promise<number> {
    const pool = await this.ready();
    const res = await pool.query(
      "UPDATE audit_entries SET batch_index = NULL, batch_root = NULL WHERE batch_index = $1",
      [batchIndex],
    );
    return res.rowCount ?? 0;
  }

  async entriesInBatch(batchIndex: number): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = await pool.query(
      "SELECT * FROM audit_entries WHERE batch_index = $1 ORDER BY seq",
      [batchIndex],
    );
    return (res.rows as AuditRow[]).map(rowToEntry);
  }

  async close(): Promise<void> {
    await this.pool?.end();
  }
}

/** pg returns BIGINT columns as strings. */
function toLink(l: ChainLink): ChainLink {
  return { ...l, seq: Number(l.seq), timestamp: Number(l.timestamp) };
}
