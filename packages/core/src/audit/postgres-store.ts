import { errorText } from "../errors.js";
import type { AuditEntry } from "../types.js";
import { type ChainLink, IntegrityChain } from "./chain.js";
import {
  type AuditRow,
  type AuditStore,
  type PaymentReservation,
  type ReservationRow,
  type SpendState,
  type StoredEntry,
  entryToRow,
  reservationToRow,
  rowToStored,
  rowsToEntries,
  rowsToReservations,
  spendState,
  warnNotRemembered,
  AGENTS_QUERY,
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

interface Queryable {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[]; rowCount: number | null }>;
}

interface PostgresClient extends Queryable {
  release(err?: Error): void;
  on(event: "error", listener: (err: Error) => void): unknown;
  removeListener(event: "error", listener: (err: Error) => void): unknown;
}

/** The part of a `pg` Pool that the store uses, so its types are not needed to compile. */
export interface PostgresPool extends Queryable {
  connect(): Promise<PostgresClient>;
  end(): Promise<void>;
}

/** Give up on a database that does not answer, rather than hold a payment forever. */
const CONNECT_TIMEOUT_MS = 10_000;
const QUERY_TIMEOUT_MS = 60_000;

/** Rows per statement when writing many links; Postgres allows 65,535 parameters. */
const LINKS_PER_INSERT = 1_000;

/**
 * Postgres-backed audit store for multi-agent operators. `pg` is an optional
 * peer dependency of @agentctl/core — it's dynamically imported here so that
 * consumers who only use the default SQLite store never pay to resolve it.
 */
export class PostgresAuditStore implements AuditStore {
  private pool?: PostgresPool;
  private initialized?: Promise<void>;
  private readonly chain: IntegrityChain;

  /** Accepts a connection string, or an already-constructed Pool (e.g. pg-mem in tests). */
  constructor(
    private readonly connection: string | PostgresPool,
    integrityDir = process.env.AGENTCTL_INTEGRITY_DIR || undefined,
  ) {
    this.chain = new IntegrityChain(integrityDir);
  }

  private async ensurePool(): Promise<PostgresPool> {
    if (this.pool) return this.pool;
    if (typeof this.connection === "string") {
      const pg = await import("pg");
      const pool = new pg.default.Pool({
        connectionString: this.connection,
        connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
        query_timeout: QUERY_TIMEOUT_MS,
      });
      // Without a listener, Node ends the process when an idle connection drops.
      pool.on("error", (err) => {
        console.warn(`agentctl: lost an idle database connection: ${errorText(err)}`);
      });
      this.pool = pool;
    } else {
      this.pool = this.connection;
    }
    return this.pool;
  }

  /** Ensure the pool exists and the schema is created; returns the ready pool. */
  private async ready(): Promise<PostgresPool> {
    this.initialized ??= this.ensurePool()
      .then((pool) => pool.query(PG_SCHEMA))
      .then(
        () => undefined,
        (err: unknown) => {
          this.initialized = undefined; // try again next time, the database may be back
          throw err;
        },
      );
    await this.initialized;
    // Safe: ensurePool() always sets this.pool before the schema query above resolves.
    return this.pool!;
  }

  /** Run `fn` in a transaction on one connection, rolling back if it throws. */
  private async tx<T>(fn: (client: PostgresClient) => Promise<T>): Promise<T> {
    const client = await (await this.ready()).connect();
    // The query in progress reports a lost connection; this only keeps Node from
    // ending the process because nobody listened to the client as well.
    const ignore = (): void => {};
    client.on("error", ignore);
    let broken: Error | undefined;
    try {
      await client.query("BEGIN");
      const out = await fn(client);
      await client.query("COMMIT");
      return out;
    } catch (err) {
      await client.query("ROLLBACK").catch((e: Error) => (broken = e));
      throw err;
    } finally {
      client.removeListener("error", ignore);
      client.release(broken);
    }
  }

  /**
   * As tx(), with every other writer for this agent locked out until it ends. The
   * reads inside then see everything committed before it.
   */
  private lockedTx<T>(agentId: string, fn: (client: PostgresClient) => Promise<T>): Promise<T> {
    let undo = (): void => {};
    return this.tx(async (client) => {
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [agentId]);
      undo = this.chain.checkpoint(agentId);
      return fn(client);
    }).catch((err: unknown) => {
      undo();
      throw err;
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
      const { entries, held, fault } = await this.checkLog(client, res.agentId, sinceMs);
      if (!admit(spendState(entries, held, fault))) return undefined;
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
    const { fault } = await this.lockedTx(agentId, (c) => this.checkLog(c, agentId, sinceMs));
    if (!fault) await this.remember(agentId);
    return fault;
  }

  async acceptHistory(agentId: string): Promise<void> {
    await this.lockedTx(agentId, (c) => this.adopt(c, agentId));
    await this.remember(agentId, true);
  }

  // ── integrity links; callers hold the agent's lock. See SqliteAuditStore. ──

  private async checkLog(client: PostgresClient, agentId: string, sinceMs: number) {
    await this.adoptOldLog(client, agentId);
    const fresh = await client.query(
      "SELECT * FROM audit_chain WHERE agent_id = $1 AND seq >= $2 ORDER BY seq",
      [agentId, this.chain.loadFrom(agentId)],
    );
    const links = (fresh.rows as ChainLink[]).map(toLink);
    const entries = await this.entryRows(client, agentId, sinceMs);
    const held = await this.reservationRows(client, agentId);
    return { entries, held, fault: this.chain.check(agentId, links, entries, held, sinceMs) };
  }

  private async adoptOldLog(client: PostgresClient, agentId: string): Promise<void> {
    if (this.chain.loadFrom(agentId) > 0 || this.chain.remembered(agentId)) return;
    if (await this.lastLink(client, agentId)) return;
    const any = await client.query("SELECT id FROM audit_entries WHERE agent_id = $1 LIMIT 1", [
      agentId,
    ]);
    if (any.rows.length > 0) await this.adopt(client, agentId);
  }

  private async adopt(client: PostgresClient, agentId: string): Promise<void> {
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

  private async lastLink(client: PostgresClient, agentId: string): Promise<ChainLink | undefined> {
    const res = await client.query(
      "SELECT * FROM audit_chain WHERE agent_id = $1 ORDER BY seq DESC LIMIT 1",
      [agentId],
    );
    const row = res.rows[0] as ChainLink | undefined;
    return row && toLink(row);
  }

  private async append(client: PostgresClient, links: ChainLink[]): Promise<void> {
    for (let i = 0; i < links.length; i += LINKS_PER_INSERT) {
      const rows = links
        .slice(i, i + LINKS_PER_INSERT)
        .map((l) => [l.agent_id, l.seq, l.kind, l.ref_id, l.timestamp, l.row_hash, l.mac]);
      const values = rows.map((row, n) => `(${row.map((_, c) => `$${n * row.length + c + 1}`)})`);
      await client.query(
        `INSERT INTO audit_chain (agent_id, seq, kind, ref_id, timestamp, row_hash, mac)
         VALUES ${values.join(", ")}`,
        rows.flat(),
      );
    }
  }

  private async remember(agentId: string, accepted = false): Promise<void> {
    if (!this.chain.remembers) return;
    const noted = this.lockedTx(agentId, async (client) => {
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
    // An acceptance that is not noted has not happened: the block would stay.
    await (accepted ? noted : noted.catch((err: unknown) => warnNotRemembered(agentId, err)));
  }

  private async entryRows(
    db: PostgresPool | PostgresClient,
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
    db: PostgresPool | PostgresClient,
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
    return rowsToReservations(rows);
  }

  async list(agentId?: string): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = agentId
      ? await pool.query("SELECT * FROM audit_entries WHERE agent_id = $1 ORDER BY seq", [agentId])
      : await pool.query("SELECT * FROM audit_entries ORDER BY seq");
    return rowsToEntries(res.rows as AuditRow[]);
  }

  async listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]> {
    return rowsToEntries(await this.entryRows(await this.ready(), agentId, sinceMs));
  }

  async getById(id: string): Promise<StoredEntry | undefined> {
    const pool = await this.ready();
    const res = await pool.query("SELECT * FROM audit_entries WHERE id = $1", [id]);
    const row = res.rows[0] as AuditRow | undefined;
    return row && rowToStored(row);
  }

  async agents(): Promise<string[]> {
    const res = await (await this.ready()).query(AGENTS_QUERY);
    return (res.rows as Array<{ agent_id: string }>).map((r) => r.agent_id);
  }

  async unbatched(): Promise<AuditEntry[]> {
    const pool = await this.ready();
    const res = await pool.query(
      "SELECT * FROM audit_entries WHERE batch_index IS NULL ORDER BY seq",
    );
    return rowsToEntries(res.rows as AuditRow[]);
  }

  async markBatched(ids: string[], batchIndex: number, batchRoot: string): Promise<void> {
    // One statement, so a crash cannot leave a split batch (some rows tagged, some not)
    // that can never be proven again.
    const pool = await this.ready();
    await pool.query(
      "UPDATE audit_entries SET batch_index = $1, batch_root = $2 WHERE id = ANY($3::text[])",
      [batchIndex, batchRoot, ids],
    );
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
    return rowsToEntries(res.rows as AuditRow[]);
  }

  async close(): Promise<void> {
    // A pool we were given belongs to whoever made it.
    if (typeof this.connection === "string") await this.pool?.end();
  }
}

/** pg returns BIGINT columns as strings. */
function toLink(l: ChainLink): ChainLink {
  return { ...l, seq: Number(l.seq), timestamp: Number(l.timestamp) };
}
