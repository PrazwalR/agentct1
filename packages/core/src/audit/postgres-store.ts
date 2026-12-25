import type { Pool as PgPool, PoolClient } from "pg";
import type { AuditEntry } from "../types.js";
import {
  type AuditRow,
  type AuditStore,
  type PaymentReservation,
  type ReservationRow,
  type SpendState,
  type StoredEntry,
  batchIndexOf,
  rowToEntry,
  rowToReservation,
  serializeRequest,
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
`;

/**
 * Postgres-backed audit store for multi-agent operators. `pg` is an optional
 * peer dependency of @agentctl/core — it's dynamically imported here so that
 * consumers who only use the default SQLite store never pay to resolve it.
 */
export class PostgresAuditStore implements AuditStore {
  private pool?: PgPool;
  private initialized?: Promise<void>;

  /** Accepts a connection string, or an already-constructed Pool (e.g. pg-mem in tests). */
  constructor(private readonly connection: string | PgPool) {}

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

  async insert(entry: AuditEntry): Promise<void> {
    await this.tx(async (client) => {
      await this.insertRow(client, entry);
      await client.query("DELETE FROM payment_reservations WHERE id = $1", [entry.id]);
    });
  }

  async reserve(
    r: PaymentReservation,
    sinceMs: number,
    admit: (state: SpendState) => boolean,
  ): Promise<boolean> {
    return this.tx(async (client) => {
      // One reservation at a time per agent, across all connections. Held until the
      // transaction ends; the reads below then see everything committed before it.
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [r.agentId]);
      const entries = await client.query(
        "SELECT * FROM audit_entries WHERE agent_id = $1 AND timestamp >= $2 ORDER BY timestamp, seq",
        [r.agentId, sinceMs],
      );
      const held = await client.query("SELECT * FROM payment_reservations WHERE agent_id = $1", [
        r.agentId,
      ]);
      const ok = admit({
        entries: (entries.rows as AuditRow[]).map(rowToEntry),
        reservations: (held.rows as ReservationRow[]).map(rowToReservation),
      });
      if (!ok) return false;
      await client.query(
        `INSERT INTO payment_reservations (id, timestamp, agent_id, request_json, decision_json)
         VALUES ($1, $2, $3, $4, $5)`,
        [r.id, r.timestamp, r.agentId, serializeRequest(r.request), JSON.stringify(r.decision)],
      );
      return true;
    });
  }

  async reservations(agentId?: string): Promise<PaymentReservation[]> {
    const pool = await this.ready();
    const res = agentId
      ? await pool.query(
          "SELECT * FROM payment_reservations WHERE agent_id = $1 ORDER BY timestamp",
          [agentId],
        )
      : await pool.query("SELECT * FROM payment_reservations ORDER BY timestamp");
    return (res.rows as ReservationRow[]).map(rowToReservation);
  }

  private async insertRow(client: PoolClient, entry: AuditEntry): Promise<void> {
    await client.query(
      `INSERT INTO audit_entries
       (id, timestamp, agent_id, request_json, decision_json, settlement_json, entry_hash, batch_index)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)`,
      [
        entry.id,
        entry.timestamp,
        entry.agentId,
        serializeRequest(entry.request),
        JSON.stringify(entry.decision),
        entry.settlement ? JSON.stringify(entry.settlement) : null,
        entry.entryHash,
      ],
    );
  }

  async list(agentId?: string): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = agentId
      ? await pool.query("SELECT * FROM audit_entries WHERE agent_id = $1 ORDER BY seq", [agentId])
      : await pool.query("SELECT * FROM audit_entries ORDER BY seq");
    return (res.rows as AuditRow[]).map(rowToEntry);
  }

  async listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = await pool.query(
      "SELECT * FROM audit_entries WHERE agent_id = $1 AND timestamp >= $2 ORDER BY timestamp, seq",
      [agentId, sinceMs],
    );
    return (res.rows as AuditRow[]).map(rowToEntry);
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
