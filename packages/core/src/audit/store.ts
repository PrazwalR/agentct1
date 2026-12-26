import { closeSync, existsSync, openSync } from "node:fs";
import Database from "better-sqlite3";
import type { Hex } from "viem";
import { type ChainLink, IntegrityChain } from "./chain.js";
import type { AuditEntry, PaymentRequest, PolicyDecision, Settlement } from "../types.js";
import { errorText } from "../errors.js";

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
  /** Set when the log was altered outside agentctl; nothing may be admitted then. */
  fault?: string;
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
  /**
   * What is wrong with the agent's log since `sinceMs`, or undefined if it is intact.
   * Optional: without it, edits to the log are only caught by `entry_hash`.
   */
  verifyIntegrity?(agentId: string, sinceMs: number): Promise<string | undefined>;
  /** Take the agent's log as it now stands as the truth, after a person reviewed it. */
  acceptHistory?(agentId: string): Promise<void>;
  list(agentId?: string): Promise<AuditEntry[]>;
  /**
   * Entries for an agent at or after `sinceMs`, oldest first. Used to rehydrate
   * guard state on startup without reading a table that grows without bound.
   */
  listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]>;
  getById(id: string): Promise<StoredEntry | undefined>;
  /** Every agent id in the log, including one that has links but no entries left. */
  agents?(): Promise<string[]>;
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

export const AGENTS_QUERY =
  "SELECT agent_id FROM audit_chain UNION SELECT agent_id FROM audit_entries " +
  "UNION SELECT agent_id FROM payment_reservations ORDER BY agent_id";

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

function serializeRequest(r: PaymentRequest): string {
  return JSON.stringify({ ...r, amount: r.amount.toString() });
}

function deserializeRequest(s: string): PaymentRequest {
  const o = JSON.parse(s) as Omit<PaymentRequest, "amount"> & { amount: string };
  return { ...o, amount: BigInt(o.amount) };
}

function rowToEntry(row: AuditRow): AuditEntry {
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

/**
 * Parse rows, leaving out any that cannot be read. agentctl never writes such a row, and
 * an altered one fails the integrity check, so what is left out here is a row a person
 * has reviewed and accepted (or an unchecked read, which only displays it).
 */
function readable<R extends { id: string }, T>(rows: R[], parse: (row: R) => T): T[] {
  const out: T[] = [];
  const bad: string[] = [];
  for (const row of rows) {
    try {
      out.push(parse(row));
    } catch {
      bad.push(row.id);
    }
  }
  if (bad.length > 0) {
    console.warn(`agentctl: left out ${bad.length} unreadable audit row(s): ${bad.join(", ")}`);
  }
  return out;
}

export const rowsToEntries = (rows: AuditRow[]): AuditEntry[] => readable(rows, rowToEntry);
export const rowsToReservations = (rows: ReservationRow[]): PaymentReservation[] =>
  readable(rows, rowToReservation);

/** What `admit` gets to see. With a fault the rows mean nothing, so they are not parsed. */
export function spendState(
  entries: AuditRow[],
  held: ReservationRow[],
  fault: string | undefined,
): SpendState {
  if (fault) return { entries: [], reservations: [], fault };
  return { entries: rowsToEntries(entries), reservations: rowsToReservations(held) };
}

/**
 * The payment is already committed when the newest link is noted outside the database.
 * Failing to note it must not look like the payment failed; the older note stays valid.
 */
export function warnNotRemembered(agentId: string, err: unknown): void {
  console.warn(
    `agentctl: could not update the integrity note for ${agentId}: ` + `${errorText(err)}`,
  );
}

/** The stored form of an entry, which is also what its integrity link commits to. */
export function entryToRow(e: AuditEntry) {
  return {
    id: e.id,
    timestamp: e.timestamp,
    agent_id: e.agentId,
    request_json: serializeRequest(e.request),
    decision_json: JSON.stringify(e.decision),
    settlement_json: e.settlement ? JSON.stringify(e.settlement) : null,
    entry_hash: e.entryHash,
  };
}

export function reservationToRow(r: PaymentReservation): ReservationRow {
  return {
    id: r.id,
    timestamp: r.timestamp,
    agent_id: r.agentId,
    request_json: serializeRequest(r.request),
    decision_json: JSON.stringify(r.decision),
  };
}

export type ReservationRow = Pick<
  AuditRow,
  "id" | "timestamp" | "agent_id" | "request_json" | "decision_json"
>;

function rowToReservation(row: ReservationRow): PaymentReservation {
  return {
    id: row.id,
    timestamp: Number(row.timestamp),
    agentId: row.agent_id,
    request: deserializeRequest(row.request_json),
    decision: JSON.parse(row.decision_json) as PolicyDecision,
  };
}

export function rowToStored(row: AuditRow): StoredEntry {
  return {
    entry: rowToEntry(row),
    batchIndex: row.batch_index === null ? null : Number(row.batch_index),
  };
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
CREATE TABLE IF NOT EXISTS audit_chain (
  agent_id      TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  ref_id        TEXT NOT NULL,
  timestamp     INTEGER NOT NULL,
  row_hash      TEXT NOT NULL,
  mac           TEXT NOT NULL,
  PRIMARY KEY (agent_id, seq)
);
`;

/** How long to wait for another process's write before giving up. */
const SQLITE_LOCK_TIMEOUT_MS = 30_000;

export class SqliteAuditStore implements AuditStore {
  private _db?: Database.Database;

  private readonly chain: IntegrityChain;

  /** `integrityDir`: see {@link IntegrityChain}. One directory per audit log. */
  constructor(
    private readonly path: string,
    integrityDir = process.env.AGENTCTL_INTEGRITY_DIR || undefined,
  ) {
    // An in-memory log starts empty every time; remembering it would be a false alarm.
    this.chain = new IntegrityChain(path === ":memory:" ? undefined : integrityDir);
  }

  private db(): Database.Database {
    this._db ??= this.open();
    return this._db;
  }

  private open(): Database.Database {
    // The log names who was paid, how much and why: not for other users of the machine.
    if (this.path !== ":memory:" && !existsSync(this.path)) {
      closeSync(openSync(this.path, "a", 0o600));
    }
    const db = new Database(this.path, { timeout: SQLITE_LOCK_TIMEOUT_MS });
    try {
      db.pragma("journal_mode = WAL");
      db.exec(SQLITE_SCHEMA);
      // Migrate a pre-existing table: CREATE TABLE IF NOT EXISTS won't add a column.
      const cols = db.prepare("PRAGMA table_info(audit_entries)").all() as Array<{ name: string }>;
      if (!cols.some((c) => c.name === "batch_root")) {
        db.exec("ALTER TABLE audit_entries ADD COLUMN batch_root TEXT");
      }
      return db;
    } catch (err) {
      db.close();
      throw err;
    }
  }

  /** Run `fn` holding the write lock, so that no other process writes until it ends. */
  private locked<T>(agentId: string, fn: () => T): T {
    const undo = this.chain.checkpoint(agentId);
    try {
      // IMMEDIATE takes the lock before reading; a deferred transaction would let two
      // processes read the same budget and then both write.
      return this.db().transaction(fn).immediate();
    } catch (err) {
      undo();
      throw err;
    }
  }

  async insert(entry: AuditEntry): Promise<void> {
    const db = this.db();
    const link = this.locked(entry.agentId, () => {
      this.adoptOldLog(entry.agentId);
      const row = entryToRow(entry);
      db.prepare(
        `INSERT INTO audit_entries
         (id, timestamp, agent_id, request_json, decision_json, settlement_json, entry_hash, batch_index)
         VALUES (@id, @timestamp, @agent_id, @request_json, @decision_json, @settlement_json, @entry_hash, NULL)`,
      ).run(row);
      db.prepare("DELETE FROM payment_reservations WHERE id = ?").run(entry.id);
      const next = this.chain.next(entry.agentId, this.lastLink(entry.agentId), "entry", row);
      this.append([next]);
      return next;
    });
    this.chain.wrote(link);
    this.remember(entry.agentId);
  }

  async reserve(
    r: PaymentReservation,
    sinceMs: number,
    admit: (state: SpendState) => boolean,
  ): Promise<boolean> {
    const db = this.db();
    const link = this.locked(r.agentId, () => {
      const { entries, held, fault } = this.checkLog(r.agentId, sinceMs);
      if (!admit(spendState(entries, held, fault))) return undefined;
      const row = reservationToRow(r);
      db.prepare(
        `INSERT INTO payment_reservations (id, timestamp, agent_id, request_json, decision_json)
         VALUES (@id, @timestamp, @agent_id, @request_json, @decision_json)`,
      ).run(row);
      const next = this.chain.next(r.agentId, this.lastLink(r.agentId), "reserve", row);
      this.append([next]);
      return next;
    });
    if (!link) return false;
    this.chain.wrote(link);
    this.remember(r.agentId);
    return true;
  }

  async verifyIntegrity(agentId: string, sinceMs: number): Promise<string | undefined> {
    const { fault } = this.locked(agentId, () => this.checkLog(agentId, sinceMs));
    if (!fault) this.remember(agentId);
    return fault;
  }

  async acceptHistory(agentId: string): Promise<void> {
    this.locked(agentId, () => this.adopt(agentId));
    this.remember(agentId, true);
  }

  // ── integrity links; callers hold the write lock ──

  private checkLog(agentId: string, sinceMs: number) {
    this.adoptOldLog(agentId);
    const fresh = this.db()
      .prepare("SELECT * FROM audit_chain WHERE agent_id = ? AND seq >= ? ORDER BY seq")
      .all(agentId, this.chain.loadFrom(agentId)) as ChainLink[];
    const entries = this.entryRows(agentId, sinceMs);
    const held = this.reservationRows(agentId);
    return { entries, held, fault: this.chain.check(agentId, fresh, entries, held, sinceMs) };
  }

  /** A log written before links existed gets them once. One that lost them does not. */
  private adoptOldLog(agentId: string): void {
    if (!this.lastLink(agentId) && !this.chain.remembered(agentId)) {
      if (this.chain.loadFrom(agentId) > 0) return;
      const any = "SELECT 1 FROM audit_entries WHERE agent_id = ? LIMIT 1";
      if (this.db().prepare(any).get(agentId)) this.adopt(agentId);
    }
  }

  private adopt(agentId: string): void {
    this.append(
      this.chain.adopt(
        agentId,
        this.lastLink(agentId),
        this.entryRows(agentId, 0),
        this.reservationRows(agentId),
      ),
    );
  }

  private lastLink(agentId: string): ChainLink | undefined {
    return this.db()
      .prepare("SELECT * FROM audit_chain WHERE agent_id = ? ORDER BY seq DESC LIMIT 1")
      .get(agentId) as ChainLink | undefined;
  }

  private append(links: ChainLink[]): void {
    const stmt = this.db().prepare(
      `INSERT INTO audit_chain (agent_id, seq, kind, ref_id, timestamp, row_hash, mac)
       VALUES (@agent_id, @seq, @kind, @ref_id, @timestamp, @row_hash, @mac)`,
    );
    for (const l of links) stmt.run(l);
  }

  /**
   * Note the newest link outside the database. After the commit, so it can never run
   * ahead of the log; under the lock, so it can never go backwards. If the link noted
   * before is gone, the log was altered: keep the note, it is the evidence.
   */
  private remember(agentId: string, accepted = false): void {
    if (!this.chain.remembers) return;
    try {
      this.locked(agentId, () => {
        const before = this.chain.remembered(agentId);
        const still =
          !before ||
          this.db()
            .prepare("SELECT 1 FROM audit_chain WHERE agent_id = ? AND seq = ? AND mac = ?")
            .get(agentId, before.seq, before.mac);
        const last = this.lastLink(agentId);
        if (last && (accepted || still)) this.chain.remember(agentId, last);
      });
    } catch (err) {
      // An acceptance that is not noted has not happened: the block would stay.
      if (accepted) throw err;
      warnNotRemembered(agentId, err);
    }
  }

  async reservations(agentId?: string): Promise<PaymentReservation[]> {
    return rowsToReservations(this.reservationRows(agentId));
  }

  private reservationRows(agentId?: string): ReservationRow[] {
    const db = this.db();
    return (
      agentId
        ? db
            .prepare("SELECT * FROM payment_reservations WHERE agent_id = ? ORDER BY rowid")
            .all(agentId)
        : db.prepare("SELECT * FROM payment_reservations ORDER BY rowid").all()
    ) as ReservationRow[];
  }

  async list(agentId?: string): Promise<AuditEntry[]> {
    const db = this.db();
    const rows = (
      agentId
        ? db.prepare("SELECT * FROM audit_entries WHERE agent_id = ? ORDER BY rowid").all(agentId)
        : db.prepare("SELECT * FROM audit_entries ORDER BY rowid").all()
    ) as AuditRow[];
    return rowsToEntries(rows);
  }

  async listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]> {
    return rowsToEntries(this.entryRows(agentId, sinceMs));
  }

  private entryRows(agentId: string, sinceMs: number): AuditRow[] {
    return this.db()
      .prepare(
        "SELECT * FROM audit_entries WHERE agent_id = ? AND timestamp >= ? ORDER BY timestamp, rowid",
      )
      .all(agentId, sinceMs) as AuditRow[];
  }

  async getById(id: string): Promise<StoredEntry | undefined> {
    const row = this.db().prepare("SELECT * FROM audit_entries WHERE id = ?").get(id) as
      AuditRow | undefined;
    if (!row) return undefined;
    return rowToStored(row);
  }

  async agents(): Promise<string[]> {
    return this.db().prepare(AGENTS_QUERY).pluck().all() as string[];
  }

  async unbatched(): Promise<AuditEntry[]> {
    const rows = this.db()
      .prepare("SELECT * FROM audit_entries WHERE batch_index IS NULL ORDER BY rowid")
      .all() as AuditRow[];
    return rowsToEntries(rows);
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
    return rowsToEntries(rows);
  }

  async close(): Promise<void> {
    this._db?.close();
    this._db = undefined;
  }
}
