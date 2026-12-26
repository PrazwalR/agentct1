import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach } from "vitest";

/** These run the built command (`pnpm -r build` first), as its users do. */
const CLI = fileURLToPath(new URL("../../dist/cli.js", import.meta.url));
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const PAYEE = "0x1111111111111111111111111111111111111111";

export let dir: string;
export let db: string;
const children: ChildProcess[] = [];
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "agentctl-cli-"));
  db = join(dir, "a.sqlite");
});
afterEach(() => {
  for (const c of children.splice(0)) c.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
});

export function start(args: string[], env: Record<string, string> = {}, input = "") {
  const child = spawn(process.execPath, [CLI, ...args], {
    cwd: dir,
    env: { PATH: process.env.PATH, ...env },
  });
  children.push(child);
  const out = { child, stdout: "", stderr: "" };
  child.stdout.on("data", (d) => (out.stdout += d));
  child.stderr.on("data", (d) => (out.stderr += d));
  child.stdin.end(input);
  return out;
}

export async function run(args: string[], env: Record<string, string> = {}, input = "") {
  const out = start(args, env, input);
  const code = await new Promise<number | null>((done) => out.child.on("close", done));
  return { code, stdout: out.stdout, stderr: out.stderr };
}

export async function until(ready: () => boolean) {
  const deadline = Date.now() + 10_000;
  while (!ready()) {
    if (Date.now() > deadline) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 20));
  }
}

export const policy = {
  rules: [{ type: "spend-cap", window: "day", maxAmount: 20 }],
  anomalyThreshold: 0.99,
  anomalyAction: "escalate",
};
/** The same rule as the engine stores it: exact token units instead of dollars. */
export const policyFile = (usd: number) => {
  const maxAmount = { __bigint: String(usd * 1_000_000) };
  return JSON.stringify({
    ...policy,
    agentId: "a",
    rules: [{ ...policy.rules[0], maxAmount, token: USDC }],
  });
};
export const request = {
  intent: "x",
  amount: "15000000",
  token: USDC,
  recipient: PAYEE,
  agentId: "a",
};
export const evaluate = async (message: object) => {
  const r = await run(["eval"], {}, JSON.stringify(message));
  return { ...r, reply: r.code === 0 ? JSON.parse(r.stdout) : undefined };
};
export const reserve = (over = {}) =>
  evaluate({ op: "reserve", policy, request: { ...request, db }, ...over });

/** better-sqlite3 belongs to core, so changes go through core's own copy of it. */
export function tamper(sql: string) {
  const core = createRequire(import.meta.url).resolve("@agentctl/core");
  const Database = createRequire(core)("better-sqlite3");
  const handle = new Database(db);
  handle.exec(sql);
  handle.close();
}
