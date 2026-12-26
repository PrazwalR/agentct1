import type { AuditEntry } from "./types.js";

export interface CounterpartyStat {
  recipient: string;
  token: string;
  count: number;
  /** Settled spend of `token` to this recipient, in token units (as a string). */
  totalSpend: string;
}

export interface AnalyticsReport {
  total: number;
  verdicts: { allow: number; block: number; escalate: number };
  /** Payments that actually settled. */
  settled: number;
  /** Settled spend per token address, in token units (as a string). */
  totalSpendByToken: Record<string, string>;
  /** Top recipients by settled spend, one row per token: units of two tokens do not add up. */
  topCounterparties: CounterpartyStat[];
  /** Payments that fired a behavioral anomaly check. */
  anomalies: number;
  blockRate: number;
  escalateRate: number;
  firstTimestamp?: number;
  lastTimestamp?: number;
}

/** Aggregate an audit log into spending + risk analytics for an operator. */
export function report(entries: AuditEntry[], opts: { topN?: number } = {}): AnalyticsReport {
  const topN = opts.topN ?? 5;
  const verdicts = { allow: 0, block: 0, escalate: 0 };
  const spendByToken = new Map<string, bigint>();
  const counterparties = new Map<
    string,
    { recipient: string; token: string; count: number; spend: bigint }
  >();
  let settled = 0;
  let anomalies = 0;
  let first: number | undefined;
  let last: number | undefined;

  for (const e of entries) {
    verdicts[e.decision.verdict]++;
    if (e.decision.checks.some((c) => !c.passed && c.id.startsWith("behavioral-"))) anomalies++;
    first = first === undefined ? e.timestamp : Math.min(first, e.timestamp);
    last = last === undefined ? e.timestamp : Math.max(last, e.timestamp);

    if (e.settlement?.success) {
      settled++;
      const token = e.request.token.toLowerCase();
      spendByToken.set(token, (spendByToken.get(token) ?? 0n) + e.request.amount);
      const recipient = e.request.recipient.toLowerCase();
      const key = `${recipient} ${token}`;
      const cp = counterparties.get(key) ?? { recipient, token, count: 0, spend: 0n };
      cp.count++;
      cp.spend += e.request.amount;
      counterparties.set(key, cp);
    }
  }

  const topCounterparties = [...counterparties.values()]
    .sort((a, b) => (a.spend < b.spend ? 1 : a.spend > b.spend ? -1 : 0))
    .slice(0, topN)
    .map(({ spend, ...row }) => ({ ...row, totalSpend: spend.toString() }));

  const total = entries.length;
  return {
    total,
    verdicts,
    settled,
    totalSpendByToken: Object.fromEntries([...spendByToken].map(([k, v]) => [k, v.toString()])),
    topCounterparties,
    anomalies,
    blockRate: total ? verdicts.block / total : 0,
    escalateRate: total ? verdicts.escalate / total : 0,
    firstTimestamp: first,
    lastTimestamp: last,
  };
}
