import { type Address, type Hex, isAddress, keccak256, toHex } from "viem";
import { randomUUID } from "node:crypto";
import type { AuditEntry, PaymentRequest, PolicyDecision, Settlement } from "../types.js";
import { type LeafContext, MerkleAuditBatch, VERDICT_CODE, ZERO_ROOT } from "./merkle.js";
import { AuditAnchorClient, type LeafFields } from "./anchor.js";
import {
  type AuditStore,
  type PaymentReservation,
  type SpendState,
  SqliteAuditStore,
} from "./store.js";
import { PostgresAuditStore } from "./postgres-store.js";
import { errorText } from "../errors.js";

export interface AnchorConfig {
  chain: string;
  contractAddress: string;
  intervalMs?: number;
  /** Key that pays gas for root commits. Required to actually anchor. */
  committerKey?: Hex;
  rpcUrl?: string;
  /**
   * Block tag a commit must reach before entries are tagged as anchored.
   * Default "safe" — see AnchorClientConfig. Use "latest" only on a devnet whose
   * safe/finalized tags never advance.
   */
  confirmationTag?: "latest" | "safe" | "finalized";
  confirmationTimeoutMs?: number;
}

/**
 * Canonical, bigint-safe serialization of the audited fields → keccak256 leaf.
 *
 * `settlement` and `resourceUrl` are included deliberately. While they sat outside
 * the preimage, anyone with database write access — no committer key needed — could
 * rewrite whether a payment actually executed, and its transaction hash, on an
 * already-anchored entry: the recomputed root stayed bit-identical and verification
 * still passed. Tamper-evidence covered the decision and not the outcome, which is
 * the half an auditor cares about.
 */
export function hashEntry(
  req: PaymentRequest,
  decision: PolicyDecision,
  settlement?: Settlement,
): Hex {
  const canonical = JSON.stringify({
    intent: req.intent,
    amount: req.amount.toString(),
    token: req.token.toLowerCase(),
    recipient: req.recipient.toLowerCase(),
    chain: req.chain,
    agentId: req.agentId,
    resourceUrl: req.resourceUrl ?? null,
    verdict: decision.verdict,
    riskScore: decision.riskScore,
    checks: decision.checks.map((c) => `${c.id}:${c.passed}`),
    settlement: settlement
      ? {
          success: settlement.success,
          txHash: settlement.txHash?.toLowerCase() ?? null,
          nonce: settlement.nonce?.toLowerCase() ?? null,
          facilitator: settlement.facilitator ?? null,
          // Added only when set, so hashes of entries written before this field
          // existed (including anchored ones) are unchanged.
          ...(settlement.unconfirmed ? { unconfirmed: true } : {}),
        }
      : null,
  });
  return keccak256(toHex(canonical));
}

/**
 * Re-derive an entry's hash from its current contents.
 *
 * The stored `entry_hash` column must never be trusted when building or checking a
 * proof. It is written once at record time, so an attacker with database write
 * access could edit any field the leaf does not carry directly — amount, intent,
 * token, risk score, checks, settlement — and the stored hash, and therefore the
 * proof, would still match. Putting settlement inside hashEntry() is useless on its
 * own; the hash has to be recomputed from the row at verification time.
 */
export function recomputeEntryHash(e: AuditEntry): Hex {
  return hashEntry(e.request, e.decision, e.settlement);
}

/** An entry with its hash re-derived, so the leaf reflects the row's real contents. */
function canonicalize(e: AuditEntry): AuditEntry {
  return { ...e, entryHash: recomputeEntryHash(e) };
}

export interface FlushResult {
  batchIndex: number;
  root: Hex;
  txHash: Hex;
  entryCount: number;
}

export interface EntryProof {
  batchIndex: number;
  leaf: Hex;
  proof: Hex[];
  localRoot: Hex;
  /** The fields the contract re-hashes into the leaf; it accepts no pre-hashed leaf. */
  fields: LeafFields;
  /**
   * False when the row's stored hash disagrees with its contents — i.e. the row was
   * edited after it was written. The proof fails too, but this distinguishes
   * "someone edited the log" from "the wrong batch index" or "a reorg".
   */
  storedHashMatches: boolean;
}

export interface ReconcileResult {
  /** Batches whose locally-recorded root is absent or different on chain. */
  staleBatches: number[];
  /** Entries un-tagged so the next flush re-anchors them. */
  releasedEntries: number;
}

/** Where the log is kept when nothing else is said: a file path or a Postgres URL. */
export function defaultStore(): string {
  return process.env.AUDIT_DB_PATH || "./agentctl.sqlite";
}

function makeStore(name: string, integrityDir?: string): AuditStore {
  const store = name === "sqlite" ? defaultStore() : name;
  return /^postgres(ql)?:/.test(store)
    ? new PostgresAuditStore(store, integrityDir)
    : new SqliteAuditStore(store, integrityDir);
}

/** A store that can block or hold but not undo it would leave an agent stuck. */
function requirePairs(store: AuditStore): AuditStore {
  if (!store.reserve !== !store.reservations) {
    throw new Error("an audit store needs both reserve and reservations, or neither");
  }
  if (!store.verifyIntegrity !== !store.acceptHistory) {
    throw new Error("an audit store needs both verifyIntegrity and acceptHistory, or neither");
  }
  return store;
}

/** A batch this old on chain will not be reorganised away, so it is checked only once. */
const SETTLED_BATCH_SECONDS = 3_600;

/**
 * Records every policy decision (allowed, blocked, or escalated) to a pluggable
 * store, batches unanchored entries into a Merkle tree, and commits roots on-chain.
 */
export class AuditLogger {
  private readonly store: AuditStore;
  private readonly anchorClient?: AuditAnchorClient;
  private timer?: ReturnType<typeof setInterval>;
  /** Anchoring steps run one after another: each builds on the head the last one left. */
  private queue: Promise<unknown> = Promise.resolve();
  private ticking = false;
  /** `index:root` of batches known to be final on chain. */
  private readonly finalBatches = new Set<string>();
  private skipped = 0;

  constructor(
    store: string | AuditStore = "sqlite",
    anchor?: AnchorConfig,
    /** Ignored when `store` is an instance; give it to that instead. */
    integrityDir?: string,
  ) {
    this.store = typeof store === "string" ? makeStore(store, integrityDir) : requirePairs(store);
    if (anchor?.committerKey) {
      this.anchorClient = new AuditAnchorClient({
        chain: anchor.chain,
        contractAddress: anchor.contractAddress as Address,
        committerKey: anchor.committerKey,
        rpcUrl: anchor.rpcUrl,
        confirmationTag: anchor.confirmationTag,
        confirmationTimeoutMs: anchor.confirmationTimeoutMs,
      });
    }
  }

  async record(
    req: PaymentRequest,
    decision: PolicyDecision,
    settlement?: Settlement,
    /** The reservation this entry resolves, if the payment held one. */
    id: string = randomUUID(),
  ): Promise<AuditEntry> {
    const entry: AuditEntry = {
      id,
      timestamp: Date.now(),
      agentId: req.agentId,
      request: req,
      decision,
      settlement,
      entryHash: hashEntry(req, decision, settlement),
    };
    await this.store.insert(entry);
    return entry;
  }

  /** Whether the store can hold budget across processes. */
  get sharesReservations(): boolean {
    return this.store.reserve !== undefined && this.store.reservations !== undefined;
  }

  /** See {@link AuditStore.reserve}. */
  async reserve(
    reservation: PaymentReservation,
    sinceMs: number,
    admit: (state: SpendState) => boolean,
  ): Promise<boolean> {
    if (!this.store.reserve) throw new Error("this audit store cannot hold reservations");
    return this.store.reserve(reservation, sinceMs, admit);
  }

  /** See {@link AuditStore.verifyIntegrity}. Undefined also when the store cannot tell. */
  async verifyIntegrity(agentId: string, sinceMs = 0): Promise<string | undefined> {
    return this.store.verifyIntegrity?.(agentId, sinceMs);
  }

  /** Unblock an agent after a person has reviewed its altered log. */
  async acceptHistory(agentId: string): Promise<void> {
    if (!this.store.acceptHistory) throw new Error("this audit store does not track integrity");
    await this.store.acceptHistory(agentId);
  }

  /** Payments approved but not resolved: in flight, or left by a process that died. */
  async reservations(agentId?: string): Promise<PaymentReservation[]> {
    return (await this.store.reservations?.(agentId)) ?? [];
  }

  /**
   * Record the outcome of a payment reserved by another process (or an earlier run).
   * No settlement means it was never sent, which gives the budget back.
   */
  async resolveReservation(id: string, settlement?: Settlement): Promise<AuditEntry> {
    const held = (await this.reservations()).find((r) => r.id === id);
    if (!held) throw new Error(`no open reservation ${id} (unknown, or already reported)`);
    return this.record(held.request, held.decision, settlement, id);
  }

  /** Every agent the log knows, including one whose entries were all removed. */
  async agents(): Promise<string[]> {
    if (this.store.agents) return this.store.agents();
    return [...new Set((await this.list()).map((e) => e.agentId))];
  }

  /** The batches tagged here, as `[index on chain, root]`. */
  anchoredBatches(): Promise<Array<[number, string]>> {
    return this.store.anchoredBatches();
  }

  list(opts: { agentId?: string } = {}): Promise<AuditEntry[]> {
    return this.store.list(opts.agentId);
  }

  /** Entries for an agent at or after `sinceMs`, oldest first (guard rehydration). */
  listSince(agentId: string, sinceMs: number): Promise<AuditEntry[]> {
    return this.store.listSince(agentId, sinceMs);
  }

  async getById(id: string): Promise<(AuditEntry & { batchIndex: number | null }) | undefined> {
    const stored = await this.store.getById(id);
    return stored ? { ...stored.entry, batchIndex: stored.batchIndex } : undefined;
  }

  /**
   * Batch all not-yet-anchored entries into a Merkle tree and commit the root
   * on-chain. No-op (undefined) if anchoring isn't configured or nothing pending.
   */
  flush(): Promise<FlushResult | undefined> {
    const client = this.anchorClient;
    return client ? this.enqueue(() => this.flushWith(client)) : Promise.resolve(undefined);
  }

  private enqueue<T>(step: () => Promise<T>): Promise<T> {
    const run = this.queue.then(step);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async flushWith(client: AuditAnchorClient): Promise<FlushResult | undefined> {
    const rows = this.anchorable(await this.store.unbatched());
    if (rows.length === 0) return undefined;

    const operator = client.operatorAddress();
    const rootOf = (entries: AuditEntry[]): Hex => {
      const batch = new MerkleAuditBatch(client.leafContext(operator));
      // Canonicalize so the committed root is a function of the rows' contents, not
      // of a hash column that could already have been edited before the first flush.
      for (const entry of entries) batch.addEntry(canonicalize(entry));
      return batch.root();
    };

    // Name the head we are extending. The contract rejects anything else, so an
    // operator cannot publish a second, conflicting version of their history.
    const prevRoot = await client.head(operator);
    if (await this.adoptUntagged(client, operator, prevRoot, rows, rootOf)) {
      return this.flushWith(client);
    }
    const root = rootOf(rows);

    // The index comes from the commit's own BatchCommitted event, and commit()
    // does not return until the block is durable — tagging rows before that would
    // let a reorg silently un-anchor them with no path back (unbatched() filters
    // on batch_index IS NULL, so they would never be retried).
    const { txHash, batchIndex } = await client.commit(prevRoot, root, rows.length);

    await this.store.markBatched(
      rows.map((r) => r.id),
      batchIndex,
      root,
    );
    return { batchIndex, root, txHash, entryCount: rows.length };
  }

  /**
   * The contract's leaf holds an EVM address, so payments to other chains (Solana)
   * cannot be anchored. They stay in the log, covered by its integrity chain only.
   */
  private anchorable(rows: AuditEntry[]): AuditEntry[] {
    const evm = rows.filter((e) => isAddress(e.request.recipient, { strict: false }));
    const skipped = rows.length - evm.length;
    if (skipped > this.skipped) {
      console.warn(`agentctl: ${skipped} entries to non-EVM recipients cannot be anchored`);
    }
    this.skipped = skipped;
    return evm;
  }

  /**
   * Tag the entries of a commit that landed but was never recorded here, because the
   * process died or gave up waiting. Committing them again would publish them twice.
   */
  private async adoptUntagged(
    client: AuditAnchorClient,
    operator: Address,
    head: Hex,
    rows: AuditEntry[],
    rootOf: (entries: AuditEntry[]) => Hex,
  ): Promise<boolean> {
    if (head === ZERO_ROOT) return false;
    if ((await this.store.anchoredBatches()).some(([, root]) => root === head)) return false;
    const last = (await client.getBatchCount(operator)) - 1;
    const batch = await client.getBatch(operator, last);
    if (!batch.found || batch.root !== head || batch.entryCount > rows.length) return false;
    const members = rows.slice(0, batch.entryCount);
    if (rootOf(members) !== head) return false;
    await this.store.markBatched(
      members.map((e) => e.id),
      last,
      head,
    );
    return true;
  }

  /**
   * Re-check locally-anchored batches against chain and release any whose root is
   * absent or different, so the next flush() re-anchors them.
   *
   * Covers a reorg that dropped a commit we already recorded. The opposite, a commit
   * that landed but was not recorded, is handled by flush(). Safe to run at any time.
   */
  reconcile(): Promise<ReconcileResult | undefined> {
    const client = this.anchorClient;
    return client ? this.enqueue(() => this.reconcileWith(client)) : Promise.resolve(undefined);
  }

  private async reconcileWith(client: AuditAnchorClient): Promise<ReconcileResult> {
    const operator = client.operatorAddress();
    const staleBatches: number[] = [];
    let releasedEntries = 0;

    for (const [batchIndex, localRoot] of await this.store.anchoredBatches()) {
      const key = `${batchIndex}:${localRoot}`;
      if (this.finalBatches.has(key)) continue;
      const onChain = await client.getBatch(operator, batchIndex);
      const matches = onChain.found && onChain.root.toLowerCase() === localRoot.toLowerCase();
      if (matches) {
        const age = Date.now() / 1000 - onChain.timestamp;
        if (age > SETTLED_BATCH_SECONDS) this.finalBatches.add(key);
        continue;
      }
      staleBatches.push(batchIndex);
      releasedEntries += await this.store.releaseBatch(batchIndex);
    }
    return { staleBatches, releasedEntries };
  }

  /** Rebuild a committed batch and produce a proof for a single entry. */
  async proofFor(entryId: string, ctx: LeafContext): Promise<EntryProof | undefined> {
    const target = await this.getById(entryId);
    if (!target || target.batchIndex === null) return undefined;
    const proofs = await this.proofsForBatch(target.batchIndex, ctx);
    return proofs.get(entryId);
  }

  /**
   * Proofs for every entry in one batch, building the tree once.
   *
   * `proofFor` per entry rebuilds the whole batch tree each time, which makes
   * verifying a log O(N^2); callers walking a batch should use this instead.
   */
  async proofsForBatch(batchIndex: number, ctx: LeafContext): Promise<Map<string, EntryProof>> {
    const rows = await this.store.entriesInBatch(batchIndex);
    const canonical = rows.map(canonicalize);
    const batch = new MerkleAuditBatch(ctx);
    for (const entry of canonical) batch.addEntry(entry);
    const localRoot = batch.root();

    const out = new Map<string, EntryProof>();
    canonical.forEach((entry, i) => {
      out.set(entry.id, {
        batchIndex,
        leaf: batch.leafAt(i),
        proof: batch.proofAt(i),
        localRoot,
        fields: {
          agentId: entry.agentId,
          timestamp: BigInt(entry.timestamp),
          recipient: entry.request.recipient,
          verdict: VERDICT_CODE[entry.decision.verdict],
          // Derived, never the stored column.
          entryHash: entry.entryHash,
        },
        storedHashMatches: entry.entryHash === rows[i]!.entryHash,
      });
    });
    return out;
  }

  /**
   * Anchor on a timer. Each tick reconciles first (releasing batches a reorg dropped)
   * and then flushes, so a dropped commit is retried rather than stranded.
   *
   * Errors are logged, never thrown: a scheduler that dies on one bad RPC response
   * stops anchoring forever, which is worse than a noisy log.
   */
  startAnchorScheduler(intervalMs: number): void {
    if (!this.anchorClient || this.timer) return;
    this.timer = setInterval(() => void this.anchorTick(), intervalMs);
    // Never hold the process open just to anchor.
    if (typeof this.timer.unref === "function") this.timer.unref();
  }

  stopAnchorScheduler(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  /** One reconcile-then-flush cycle. Exposed so an operator can trigger it manually. */
  async anchorTick(): Promise<FlushResult | undefined> {
    if (this.ticking) return undefined; // a previous tick is still awaiting finality
    this.ticking = true;
    const warn = (step: string) => (err: unknown) => {
      console.warn(`agentctl: ${step} failed, will retry next interval — ${errorText(err)}`);
      return undefined;
    };
    try {
      await this.reconcile().catch(warn("checking anchored batches"));
      return await this.flush().catch(warn("anchoring"));
    } finally {
      this.ticking = false;
    }
  }

  /** A commit still waiting for finality is not waited for: the next flush adopts it. */
  async close(): Promise<void> {
    this.stopAnchorScheduler();
    await this.store.close();
  }
}
