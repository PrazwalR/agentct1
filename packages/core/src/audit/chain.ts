import { createHash, createHmac, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

/**
 * Tamper detection for the live audit log.
 *
 * Spend limits are rebuilt from the log, so whoever can quietly edit it can spend the
 * budget twice. `entry_hash` cannot prevent that: it does not cover the timestamp, a
 * deleted row takes its hash along, and anyone can recompute it. So every write also
 * appends a link that commits to the full row and to the link before it. A row that
 * was edited, deleted or added behind the log's back no longer matches the links.
 *
 * Without an integrity directory this stops edits by anyone who does not also rebuild
 * the links. With one, links are keyed with a secret kept outside the database, and
 * the newest link is remembered there too, so that rewriting the links or restoring an
 * older copy of the whole database is detected as well.
 */

export type LinkKind = "reserve" | "entry" | "accept";

export interface ChainLink {
  agent_id: string;
  seq: number;
  kind: LinkKind;
  /** The entry / reservation this commits to ("" for accept). */
  ref_id: string;
  timestamp: number;
  row_hash: string;
  mac: string;
}

/** The columns a link commits to. Batch tags are excluded: anchoring changes them. */
export interface LinkedRow {
  id: string;
  timestamp: number | string;
  agent_id: string;
  request_json: string;
  decision_json: string;
  settlement_json?: string | null;
  entry_hash?: string;
}

export interface Head {
  seq: number;
  mac: string;
}

/** Stands in for a remembered head that cannot be read. No real link has number 0. */
const DAMAGED: Head = { seq: 0, mac: "" };

function rowHash(r: LinkedRow): string {
  const fields = [
    r.id,
    Number(r.timestamp),
    r.agent_id,
    r.request_json,
    r.decision_json,
    r.settlement_json ?? null,
    r.entry_hash ?? null,
  ];
  return createHash("sha256").update(JSON.stringify(fields)).digest("hex");
}

export class IntegrityChain {
  private _key?: string;
  /** Links already verified by this process; later reads must extend them. */
  private readonly verified = new Map<string, ChainLink[]>();

  constructor(private readonly dir?: string) {}

  /**
   * Take back what check() learned if the surrounding transaction is then rolled back:
   * it may have seen links (an adopted old log) that were never committed.
   */
  checkpoint(agentId: string): () => void {
    const before = this.verified.get(agentId);
    return () => {
      if (before) this.verified.set(agentId, before);
      else this.verified.delete(agentId);
    };
  }

  /** First link to load for check(): the last one already verified, or the start. */
  loadFrom(agentId: string): number {
    return this.verified.get(agentId)?.at(-1)?.seq ?? 0;
  }

  next(agentId: string, prev: Head | undefined, kind: "reserve" | "entry", r: LinkedRow) {
    return this.link(agentId, prev, kind, r.id, Number(r.timestamp), rowHash(r));
  }

  /**
   * Links that take the current rows as the truth, whatever they say: for a log that
   * predates links, or one an operator has reviewed. They start a new chain, numbered
   * past anything seen so far so that it cannot be mistaken for a rollback.
   */
  adopt(
    agentId: string,
    last: Head | undefined,
    entries: LinkedRow[],
    held: LinkedRow[],
  ): ChainLink[] {
    const seq = Math.max(last?.seq ?? 0, this.remembered(agentId)?.seq ?? 0);
    const links = [this.link(agentId, { seq, mac: "" }, "accept", "", Date.now(), "")];
    const add = (kind: "reserve" | "entry") => (r: LinkedRow) =>
      links.push(this.next(agentId, links.at(-1), kind, r));
    entries.forEach(add("entry"));
    held.forEach(add("reserve"));
    return links;
  }

  /**
   * Describe what is wrong with an agent's log, or return undefined if nothing is.
   *
   * `fresh` holds the links from loadFrom() on, in order; `entries` every audit row at
   * or after `sinceMs`; `held` every open reservation. All read under one lock.
   */
  check(
    agentId: string,
    fresh: ChainLink[],
    entries: LinkedRow[],
    held: LinkedRow[],
    sinceMs: number,
  ): string | undefined {
    const known = this.verified.get(agentId) ?? [];
    const last = known.at(-1);

    // An operator's acceptance starts over; whatever came before it no longer matters.
    const restart = fresh.findLastIndex(
      (l) => l.kind === "accept" && l.seq > (last?.seq ?? 0) && l.mac === this.mac(l, undefined),
    );
    let links: ChainLink[];
    let rest: ChainLink[];
    if (restart >= 0) {
      links = [];
      rest = fresh.slice(restart);
    } else {
      if (last && fresh[0]?.mac !== last.mac) return "recorded history was removed or rewritten";
      links = [...known];
      rest = last ? fresh.slice(1) : fresh;
      if (!last && rest[0] && rest[0].seq !== 1) return "the start of the history is missing";
    }
    for (const l of rest) {
      const prev = links.at(-1);
      if ((prev && l.seq !== prev.seq + 1) || l.mac !== this.mac(l, prev)) {
        return `history link ${l.seq} does not follow from the one before it`;
      }
      links.push(l);
    }

    const head = this.remembered(agentId);
    if (head === DAMAGED) return "the note of the last state seen is unreadable";
    if (head && !(links[0]?.kind === "accept" && links[0].seq > head.seq)) {
      if (!links.some((l) => l.seq === head.seq && l.mac === head.mac)) {
        return "the log is older than the last state seen, or was rewritten";
      }
    }
    this.verified.set(agentId, links);

    // Links are sound; now the rows must be exactly what they say.
    const entryLinks = new Map<string, ChainLink>();
    const heldLinks = new Map<string, ChainLink>();
    for (const l of links) {
      if (l.kind === "reserve") heldLinks.set(l.ref_id, l);
      if (l.kind === "entry") {
        entryLinks.set(l.ref_id, l);
        heldLinks.delete(l.ref_id); // the entry resolves the reservation
      }
    }
    const recent = [...entryLinks.values()].filter((l) => l.timestamp >= sinceMs);
    return (
      compare("audit entry", entries, entryLinks, recent) ??
      compare("reservation", held, heldLinks, [...heldLinks.values()])
    );
  }

  /** Remember a link this process just committed, if nobody else's came in between. */
  wrote(link: ChainLink): void {
    const known = this.verified.get(link.agent_id) ?? [];
    const last = known.at(-1);
    if (link.seq !== (last?.seq ?? 0) + 1 || link.mac !== this.mac(link, last)) return;
    known.push(link);
    this.verified.set(link.agent_id, known);
  }

  /** The newest link remembered outside the database, if that is set up. */
  remembered(agentId: string): Head | undefined {
    const file = this.headFile(agentId);
    if (!file || !existsSync(file)) return undefined;
    try {
      const head = JSON.parse(readFileSync(file, "utf8")) as Partial<Head> | null;
      if (typeof head?.mac === "string" && Number.isSafeInteger(head.seq)) return head as Head;
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    }
    return DAMAGED;
  }

  get remembers(): boolean {
    return this.dir !== undefined;
  }

  remember(agentId: string, head: Head): void {
    const file = this.headFile(agentId);
    if (!file) return;
    const tmp = `${file}.${randomBytes(6).toString("hex")}`;
    const fd = openSync(tmp, "wx", 0o600);
    try {
      writeFileSync(fd, JSON.stringify({ seq: head.seq, mac: head.mac }));
      // Before the rename, or a power cut can leave an empty file under the real name.
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, file);
  }

  private link(
    agentId: string,
    prev: Head | undefined,
    kind: LinkKind,
    refId: string,
    timestamp: number,
    hash: string,
  ): ChainLink {
    const l = {
      agent_id: agentId,
      seq: (prev?.seq ?? 0) + 1,
      kind,
      ref_id: refId,
      timestamp,
      row_hash: hash,
      mac: "",
    };
    return { ...l, mac: this.mac(l, prev) };
  }

  private mac(l: ChainLink, prev: Head | undefined): string {
    const before = l.kind === "accept" ? "" : (prev?.mac ?? "");
    return createHmac("sha256", this.key())
      .update(
        JSON.stringify([before, l.agent_id, l.seq, l.kind, l.ref_id, l.timestamp, l.row_hash]),
      )
      .digest("hex");
  }

  private key(): string {
    if (this._key !== undefined) return this._key;
    if (!this.dir) return (this._key = "agentctl");
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const file = join(this.dir, "key");
    if (!existsSync(file)) {
      // Write aside, then link: processes starting together must agree on one key, and
      // none may read it half-written.
      const tmp = `${file}.${randomBytes(6).toString("hex")}`;
      writeFileSync(tmp, randomBytes(32).toString("hex"), { mode: 0o600 });
      try {
        linkSync(tmp, file);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      } finally {
        unlinkSync(tmp);
      }
    }
    const key = readFileSync(file, "utf8").trim();
    if (key.length < 32) throw new Error(`integrity key ${file} is missing or too short`);
    return (this._key = key);
  }

  private headFile(agentId: string): string | undefined {
    if (!this.dir) return undefined;
    const name = createHash("sha256").update(agentId).digest("hex").slice(0, 32);
    return join(this.dir, `${name}.head`);
  }
}

function compare(
  what: string,
  rows: LinkedRow[],
  links: Map<string, ChainLink>,
  required: ChainLink[],
): string | undefined {
  const present = new Set<string>();
  for (const r of rows) {
    const l = links.get(r.id);
    if (!l) return `${what} ${r.id} was added outside agentctl`;
    if (l.row_hash !== rowHash(r)) return `${what} ${r.id} was edited`;
    present.add(r.id);
  }
  const missing = required.find((l) => !present.has(l.ref_id));
  return missing && `${what} ${missing.ref_id} was deleted or moved in time`;
}
