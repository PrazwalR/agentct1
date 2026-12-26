import {
  AuditAnchorClient,
  type AuditEntry,
  type AuditLogger,
  type EntryProof,
  type OnChainBatch,
  errorText,
} from "@agentctl/core";
import type { Address, Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { count, print } from "./output.js";

export interface VerifyOptions {
  chain: string;
  agent?: string;
  operator?: string;
}

/** Exit codes: something is wrong with the log, or nothing could be concluded about it. */
const ALTERED = 2;
const INCONCLUSIVE = 1;

/** Undefined falls through to the chain's built-in public RPC. */
function rpcUrlFor(chain: string): string | undefined {
  if (chain === "eip155:8453") return process.env.RPC_BASE;
  if (chain === "eip155:84532") return process.env.RPC_BASE_SEPOLIA;
  return undefined;
}

/**
 * Verification needs only the operator's PUBLIC address, so that a third party can check
 * the log. The committer key is accepted as a shortcut for the operator's own use.
 */
function configure(opts: VerifyOptions): { anchor: AuditAnchorClient; operator: Address } {
  const contractAddress = process.env.AUDIT_ANCHOR_ADDRESS as Address | undefined;
  if (!contractAddress) throw new Error("--verify needs AUDIT_ANCHOR_ADDRESS in the environment");
  const key = process.env.ANCHOR_COMMITTER_KEY as Hex | undefined;
  const operator = (opts.operator ?? (key && privateKeyToAccount(key).address)) as
    Address | undefined;
  if (!operator) {
    throw new Error("--verify needs --operator <address>, or ANCHOR_COMMITTER_KEY");
  }
  const { chain } = opts;
  const anchor = new AuditAnchorClient({ chain, contractAddress, rpcUrl: rpcUrlFor(chain) });
  return { anchor, operator };
}

/**
 * Verify the audit log against the on-chain anchor, returning the exit code.
 *
 * Checks four distinct things, because inclusion alone is a weak guarantee:
 *   1. the RPC really is the configured chain;
 *   2. every anchored entry is provably in its batch (the contract recomputes the
 *      leaf from the entry's fields — no pre-hashed leaf is accepted);
 *   3. each batch's local membership matches the count committed on chain, and the
 *      operator's total committed count matches what is stored locally — this is
 *      what catches a *deleted* entry, which inclusion proofs can never reveal;
 *   4. no entry claims a timestamp after the batch that anchored it.
 */
export async function verifyLog(log: AuditLogger, opts: VerifyOptions): Promise<number> {
  const { anchor, operator } = configure(opts);
  await anchor.assertChainId();
  print(`\nverification (operator ${operator} on ${opts.chain}):`);

  const problems: string[] = [];
  const entries = new Map((await log.list({ agentId: opts.agent })).map((e) => [e.id, e]));
  const context = anchor.leafContext(operator);
  let [verified, failed, errored, anchored] = [0, 0, 0, 0];

  for (const [index] of await log.anchoredBatches()) {
    const proofs = await log.proofsForBatch(index, context);
    const ours = [...proofs].filter(([id]) => entries.has(id));
    if (ours.length === 0) continue;
    anchored += ours.length;
    try {
      const batch = await anchor.getBatch(operator, index);
      if (!batch.found) {
        failed += ours.length;
        problems.push(`batch#${index} is not on chain (${ours.length} entries affected)`);
        continue;
      }
      problems.push(...batchProblems(index, batch, proofs));
      for (const [id, proof] of ours) {
        const entry = entries.get(id)!;
        const included = await anchor.verifyEntry(operator, index, proof.fields, proof.proof);
        const problem = entryProblem(entry, batch, proof, included);
        if (problem) problems.push(`${id.slice(0, 8)} ${problem}`);
        if (problem) failed++;
        else verified++;
        print(
          `  ${id.slice(0, 8)}  batch#${index}  ${problem ? "✗ FAILED" : "✓ verified on-chain"}`,
        );
      }
    } catch (err) {
      // One unreadable batch must not discard the results already confirmed.
      errored++;
      print(`  batch#${index}  ⚠ could not verify: ${errorText(err)}`);
    }
  }

  if (opts.agent !== undefined) {
    // Under --agent the local set is a subset of what was committed.
    print("  (completeness check skipped — it needs the full log, not --agent)");
  } else {
    try {
      const committed = (await anchor.getAllBatches(operator)).reduce(
        (n, b) => n + b.entryCount,
        0,
      );
      if (committed !== anchored) {
        problems.push(
          `operator committed ${committed} entries on chain but the local log holds ` +
            `${anchored} anchored entries`,
        );
      }
    } catch (err) {
      errored++;
      print(`  ⚠ could not read the operator's batches: ${errorText(err)}`);
    }
  }

  print(
    `\n  ${verified} verified, ${failed} failed, ${entries.size - anchored} not anchored, ` +
      `${errored} could not be checked`,
  );
  for (const p of problems) print(`  ⚠ ${p}`);
  if (problems.length > 0) return ALTERED;
  if (verified === 0) print("  ⚠ nothing was verified");
  return errored > 0 || verified === 0 ? INCONCLUSIVE : 0;
}

/** Problems with a batch as a whole. Inclusion proofs cannot reveal a removed entry; the count can. */
function batchProblems(
  index: number,
  batch: OnChainBatch,
  proofs: Map<string, EntryProof>,
): string[] {
  const missing = batch.entryCount - proofs.size;
  if (missing === 0) return [];
  const where = missing > 0 ? "missing from the local log" : "local but never committed";
  return [
    `batch#${index} holds ${count(proofs.size, "entry", "entries")} locally but ` +
      `${batch.entryCount} committed — ${count(Math.abs(missing), "entry is", "entries are")} ${where}`,
  ];
}

function entryProblem(
  entry: AuditEntry,
  batch: OnChainBatch,
  proof: EntryProof,
  included: boolean,
): string | undefined {
  if (!proof.storedHashMatches) {
    return "was EDITED after it was recorded: its contents no longer match its own hash";
  }
  if (entry.timestamp > batch.timestamp * 1000) return "claims a time after it was anchored";
  return included ? undefined : "does not match what was committed on chain";
}
