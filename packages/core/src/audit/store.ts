import Database from "better-sqlite3";
import type { Hex } from "viem";
import type { AuditEntry, PaymentRequest, PolicyDecision, Settlement } from "../types.js";

/** A stored entry plus which committed batch it belongs to (null = not anchored). */
export interface StoredEntry {
  entry: AuditEntry;
  batchIndex: number | null;
}

/**
 * Budget held for an approved payment whose outcome is not known yet. Shared through
 * the store so that every process of an agent sees it, and so that a process dying
 * mid-payment leaves evidence (and a counted spend) behind instead of nothing.
 */
export interface PaymentReservation {
  /** Becomes the id of the audit entry that resolves it. */
  id: string;
  timestamp: number;
  agentId: string;
  request: PaymentRequest;
  decision: PolicyDecision;
}

/** An agent's recent spending, read under the store's reservation lock. */
export interface SpendState {
  entries: AuditEntry[];
  reservations: PaymentReservation[];
}

/**
 * Storage backend for the audit log. SQLite for the CLI / single-agent case,
 * Postgres for multi-agent operators — same async interface either way.
 */
export interface AuditStore {
  /** Append an entry and, atomically, clear the reservation with the same id if any. */
  insert(entry: AuditEntry): Promise<void>;
  /**
   * Atomically: read the agent's spending since `sinceMs`, ask `admit`, and if it
   * agrees save the reservation. No other process may reserve for this agent in
   * between. Optional: without it, caps are only enforced within one process.
   */
  reserve?(
    reservation: PaymentReservation,
    sinceMs: number,
    admit: (state: SpendState) => boolean,
  ): Promise<boolean>;
  /** Unresolved reservations, oldest first. Implement together with `reserve`. */
  reservations?(agentId?: string): Promise<PaymentReservation[]>;
  list(agentId?: string): Promise<AuditEntry[]>;
  /**
   * Entries for an agent at or after `sinceMs`, oldest first. Used to rehydrate
   * guard state on startup without reading a table that grows without bound.
   */
  listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]>;
  getById(id: string): Promise<StoredEntry | undefined>;
  unbatched(): Promise<AuditEntry[]>;
  /** Tag entries as anchored. The root is recorded so a reorg can be detected later. */
  markBatched(ids: string[], batchIndex: number, batchRoot: string): Promise<void>;
  entriesInBatch(batchIndex: number): Promise<AuditEntry[]>;
  /** Distinct (batchIndex, root) pairs recorded locally, for reconciliation. */
  anchoredBatches(): Promise<Array<[number, string]>>;
  /** Un-tag a batch so its entries are re-anchored. Returns rows released. */
  releaseBatch(batchIndex: number): Promise<number>;
  close(): Promise<void>;
}

// ─── shared (de)serialization ────────────────────────────────────────────────

export interface AuditRow {
  id: string;
  timestamp: number | string;
  agent_id: string;
  request_json: string;
  decision_json: string;
  settlement_json: string | null;
  entry_hash: string;
  batch_index: number | string | null;
  batch_root: string | null;
}

export function serializeRequest(r: PaymentRequest): string {
  return JSON.stringify({ ...r, amount: r.amount.toString() });
}

function deserializeRequest(s: string): PaymentRequest {
  const o = JSON.parse(s) as Omit<PaymentRequest, "amount"> & { amount: string };
  return { ...o, amount: BigInt(o.amount) };
}

export function rowToEntry(row: AuditRow): AuditEntry {
  return {
    id: row.id,
    timestamp: Number(row.timestamp),
    agentId: row.agent_id,
    request: deserializeRequest(row.request_json),
    decision: JSON.parse(row.decision_json) as PolicyDecision,
    settlement: row.settlement_json ? (JSON.parse(row.settlement_json) as Settlement) : undefined,
    entryHash: row.entry_hash as Hex,
  };
}

export type ReservationRow = Pick<
  AuditRow,
  "id" | "timestamp" | "agent_id" | "request_json" | "decision_json"
>;

export function rowToReservation(row: ReservationRow): PaymentReservation {
  return {
    id: row.id,
    timestamp: Number(row.timestamp),
    agentId: row.agent_id,
    request: deserializeRequest(row.request_json),
    decision: JSON.parse(row.decision_json) as PolicyDecision,
  };
}

export function batchIndexOf(row: AuditRow): number | null {
  return row.batch_index === null ? null : Number(row.batch_index);
}

// ─── SQLite backend ──────────────────────────────────────────────────────────

const SQLITE_SCHEMA = `
CREATE TABLE IF NOT EXISTS audit_entries (
  id            TEXT PRIMARY KEY,
  timestamp     INTEGER NOT NULL,
  agent_id      TEXT NOT NULL,
  request_json  TEXT NOT NULL,
  decision_json TEXT NOT NULL,
  settlement_json TEXT,
  entry_hash    TEXT NOT NULL,
  batch_index   INTEGER,
  batch_root    TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_entries(agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_batch ON audit_entries(batch_index);
CREATE INDEX IF NOT EXISTS idx_audit_agent_ts ON audit_entries(agent_id, timestamp);
CREATE TABLE IF NOT EXISTS payment_reservations (
  id            TEXT PRIMARY KEY,
  timestamp     INTEGER NOT NULL,
  agent_id      TEXT NOT NULL,
  request_json  TEXT NOT NULL,
  decision_json TEXT NOT NULL
);
`;

export class SqliteAuditStore implements AuditStore {
  private _db?: Database.Database;

  constructor(private readonly path: string) {}

  private db(): Database.Database {
    if (!this._db) {
      this._db = new Database(this.path);
      this._db.pragma("journal_mode = WAL");
      this._db.exec(SQLITE_SCHEMA);
      // Migrate a pre-existing table: CREATE TABLE IF NOT EXISTS won't add a column.
      const cols = this._db.prepare("PRAGMA table_info(audit_entries)").all() as Array<{
        name: string;
      }>;
      if (!cols.some((c) => c.name === "batch_root")) {
        this._db.exec("ALTER TABLE audit_entries ADD COLUMN batch_root TEXT");
      }
    }
    return this._db;
  }

  async insert(entry: AuditEntry): Promise<void> {
    const db = this.db();
    db.transaction(() => {
      db.prepare(
        `INSERT INTO audit_entries
         (id, timestamp, agent_id, request_json, decision_json, settlement_json, entry_hash, batch_index)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      ).run(
        entry.id,
        entry.timestamp,
        entry.agentId,
        serializeRequest(entry.request),
        JSON.stringify(entry.decision),
        entry.settlement ? JSON.stringify(entry.settlement) : null,
        entry.entryHash,
      );
      db.prepare("DELETE FROM payment_reservations WHERE id = ?").run(entry.id);
    }).immediate();
  }

  async reserve(
    r: PaymentReservation,
    sinceMs: number,
    admit: (state: SpendState) => boolean,
  ): Promise<boolean> {
    const db = this.db();
    // IMMEDIATE takes the write lock before reading; a deferred transaction would let
    // two processes read the same budget and then both write.
    return db
      .transaction(() => {
        const state = {
          entries: this.entriesSince(r.agentId, sinceMs),
          reservations: this.reservationRows(r.agentId),
        };
        if (!admit(state)) return false;
        db.prepare(
          `INSERT INTO payment_reservations (id, timestamp, agent_id, request_json, decision_json)
           VALUES (?, ?, ?, ?, ?)`,
        ).run(
          r.id,
          r.timestamp,
          r.agentId,
          serializeRequest(r.request),
          JSON.stringify(r.decision),
        );
        return true;
      })
      .immediate();
  }

  async reservations(agentId?: string): Promise<PaymentReservation[]> {
    return this.reservationRows(agentId);
  }

  private reservationRows(agentId?: string): PaymentReservation[] {
    const db = this.db();
    const rows = (
      agentId
        ? db
            .prepare("SELECT * FROM payment_reservations WHERE agent_id = ? ORDER BY rowid")
            .all(agentId)
        : db.prepare("SELECT * FROM payment_reservations ORDER BY rowid").all()
    ) as ReservationRow[];
    return rows.map(rowToReservation);
  }

  async list(agentId?: string): Promise<AuditEntry[]> {
    const db = this.db();
    const rows = (
      agentId
        ? db.prepare("SELECT * FROM audit_entries WHERE agent_id = ? ORDER BY rowid").all(agentId)
        : db.prepare("SELECT * FROM audit_entries ORDER BY rowid").all()
    ) as AuditRow[];
    return rows.map(rowToEntry);
  }

  async listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]> {
    return this.entriesSince(agentId, sinceMs);
  }

  private entriesSince(agentId: string, sinceMs: number): AuditEntry[] {
    const rows = this.db()
      .prepare(
        "SELECT * FROM audit_entries WHERE agent_id = ? AND timestamp >= ? ORDER BY timestamp, rowid",
      )
      .all(agentId, sinceMs) as AuditRow[];
    return rows.map(rowToEntry);
  }

  async getById(id: string): Promise<StoredEntry | undefined> {
    const row = this.db().prepare("SELECT * FROM audit_entries WHERE id = ?").get(id) as
      AuditRow | undefined;
    if (!row) return undefined;
    return { entry: rowToEntry(row), batchIndex: batchIndexOf(row) };
  }

  async unbatched(): Promise<AuditEntry[]> {
    const rows = this.db()
      .prepare("SELECT * FROM audit_entries WHERE batch_index IS NULL ORDER BY rowid")
      .all() as AuditRow[];
    return rows.map(rowToEntry);
  }

  async markBatched(ids: string[], batchIndex: number, batchRoot: string): Promise<void> {
    const db = this.db();
    const stmt = db.prepare(
      "UPDATE audit_entries SET batch_index = ?, batch_root = ? WHERE id = ?",
    );
    const tx = db.transaction((batch: string[]) => {
      for (const id of batch) stmt.run(batchIndex, batchRoot, id);
    });
    tx(ids);
  }

  async anchoredBatches(): Promise<Array<[number, string]>> {
    const rows = this.db()
      .prepare(
        "SELECT DISTINCT batch_index, batch_root FROM audit_entries " +
          "WHERE batch_index IS NOT NULL AND batch_root IS NOT NULL ORDER BY batch_index",
      )
      .all() as Array<{ batch_index: number; batch_root: string }>;
    return rows.map((r) => [Number(r.batch_index), r.batch_root]);
  }

  async releaseBatch(batchIndex: number): Promise<number> {
    const info = this.db()
      .prepare(
        "UPDATE audit_entries SET batch_index = NULL, batch_root = NULL WHERE batch_index = ?",
      )
      .run(batchIndex);
    return info.changes;
  }

  async entriesInBatch(batchIndex: number): Promise<AuditEntry[]> {
    const rows = this.db()
      .prepare("SELECT * FROM audit_entries WHERE batch_index = ? ORDER BY rowid")
      .all(batchIndex) as AuditRow[];
    return rows.map(rowToEntry);
  }

  async close(): Promise<void> {
    this._db?.close();
    this._db = undefined;
  }
}
