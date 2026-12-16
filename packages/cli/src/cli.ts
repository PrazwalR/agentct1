import { writeFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import {
  AuditLogger,
  type PaymentRequest,
  type Policy,
  ViemAdapter,
  amountText,
  compilePolicy,
  createGuard,
  defaultStore,
  errorText,
  getChain,
  policyToJSON,
  report,
  simulatePolicy,
  toPaymentRequest,
} from "@agentctl/core";
import { serveControlPlane } from "@agentctl/server";
import { Command } from "commander";
import { type Address, parseUnits } from "viem";
import { generatePrivateKey } from "viem/accounts";
import pkg from "../package.json" with { type: "json" };
import { runBridge } from "./bridge.js";
import {
  DEFAULT_CHAIN,
  addLLMOptions,
  dbExists,
  dbOption,
  llmConfig,
  port,
  positiveInteger,
  readPolicy,
  withLog,
} from "./options.js";
import { count, entryText, paymentText, print, printDecision, time } from "./output.js";
import { verifyLog } from "./verify.js";

const program = new Command();
program
  .name("agentctl")
  .description("Policy & observability layer for autonomous AI agent payments")
  .version(pkg.version);

/** A wallet for guards that only decide. Its key is discarded with the process. */
const throwawayWallet = (chain = DEFAULT_CHAIN) =>
  new ViemAdapter({ privateKey: generatePrivateKey(), chain });

const samplePolicy = (agentId: string, chain: string): Policy => ({
  agentId,
  anomalyThreshold: 0.8,
  anomalyAction: "escalate",
  sourceText: "max $20/day, escalate anything over $2",
  rules: [
    {
      type: "spend-cap",
      window: "day",
      maxAmount: parseUnits("20", 6),
      escalateAbove: parseUnits("2", 6),
      token: getChain(chain).usdc,
    },
  ],
});

// ─── check ───────────────────────────────────────────────────────────────────
addLLMOptions(
  program
    .command("check")
    .description("Dry-run a payment against a policy: exit 0 allowed, 2 blocked, 3 needs approval")
    .requiredOption("--amount <usd>", "amount in USD, e.g. 0.10")
    .requiredOption("--recipient <address>", "recipient address")
    .option("--intent <text>", "the agent's stated intent", "")
    .option("--token <symbol|address>", "token", "USDC")
    .option("--chain <caip2>", "CAIP-2 chain id", DEFAULT_CHAIN)
    .option("--policy <file>", "policy JSON file (default: a sample policy)")
    .option("--agent <id>", "whose history to use (default: the policy's agent)")
    .addOption(dbOption())
    .option("--no-history", "ignore recorded history (evaluate from a cold start)")
    .option("--no-llm", "skip the LLM intent check even if the environment sets one up"),
).action(async (opts) => {
  const base = opts.policy
    ? readPolicy(opts.policy)
    : samplePolicy(opts.agent ?? "cli-agent", opts.chain);
  const policy = { ...base, agentId: opts.agent ?? base.agentId };
  // A dry run needs past spending to judge a rolling cap, but must not create a log.
  const db = opts.db ?? defaultStore();
  if (opts.db && !dbExists(db)) throw new Error(`no audit log at ${db}`);
  const guard = await createGuard({
    wallet: throwawayWallet(opts.chain),
    policy,
    llm: opts.llm ? llmConfig(opts) : false,
    auditStore: opts.history && dbExists(db) ? db : ":memory:",
  });
  const req = toPaymentRequest(opts, policy.agentId);
  const decision = await guard.evaluate(req);
  await guard.auditLog.close();
  printDecision(req, decision);
  process.exitCode = { allow: 0, block: 2, escalate: 3 }[decision.verdict];
});

// ─── policy create ───────────────────────────────────────────────────────────
addLLMOptions(
  program
    .command("policy")
    .description("Manage policies")
    .command("create")
    .description("Compile a natural-language policy into JSON (Anthropic, or a local Ollama)")
    .requiredOption("--agent <id>", "agent id")
    .requiredOption("--text <nl>", "natural-language policy")
    .option("--out <file>", "output file (default: <agent>.policy.json)")
    .option("--chain <caip2>", "chain spend-cap rules are denominated in", DEFAULT_CHAIN),
).action(async (opts) => {
  const policy = await compilePolicy(opts.text, opts.agent, llmConfig(opts), opts.chain);
  const out: string = opts.out ?? `${opts.agent.replace(/[^\w.-]/g, "_")}.policy.json`;
  writeFileSync(out, `${policyToJSON(policy)}\n`);
  print(`✓ wrote ${out}. A model wrote these rules, so read them before use:`);
  print(policyToJSON(policy).replaceAll(/^/gm, "  "));
});

// ─── audit ───────────────────────────────────────────────────────────────────
program
  .command("audit")
  .description("Show the audit trail: exit 2 if it was altered (or fails --verify)")
  .option("--agent <id>", "filter by agent id")
  .addOption(dbOption())
  .option("--accept", "after reviewing an altered log, unblock --agent and trust it as it is")
  .option("--verify", "verify each anchored entry against AuditAnchor.sol")
  .option("--chain <caip2>", "chain the anchor is on", DEFAULT_CHAIN)
  .option(
    "--operator <address>",
    "operator whose batches to verify against (default: derived from ANCHOR_COMMITTER_KEY)",
  )
  .action((opts) =>
    withLog(opts, async (log) => {
      if (opts.accept) {
        if (!opts.agent) throw new Error("--accept needs --agent <id>");
        const fault = await log.verifyIntegrity(opts.agent);
        await log.acceptHistory(opts.agent);
        print(`accepted the log for ${opts.agent} (was: ${fault ?? "intact"})`);
        return;
      }
      for (const agent of opts.agent ? [opts.agent] : await log.agents()) {
        const fault = await log.verifyIntegrity(agent);
        if (!fault) continue;
        print(`✗ LOG ALTERED for ${agent}: ${fault} — its payments are blocked`);
        process.exitCode = 2;
      }
      for (const r of await log.reservations(opts.agent)) {
        print(
          `${time(r.timestamp)}  OPEN     ${paymentText(r.request)}  ` +
            `approved, outcome not reported (counts as spent)  [${r.id}]`,
        );
      }
      const entries = await log.list({ agentId: opts.agent });
      if (entries.length === 0) print("no audit entries");
      for (const e of entries) print(entryText(e));
      if (opts.verify) {
        const code = await verifyLog(log, opts);
        process.exitCode = Math.max(code, Number(process.exitCode ?? 0));
      }
    }),
  );

// ─── report (spending analytics) ─────────────────────────────────────────────
program
  .command("report")
  .description("Spending + risk analytics over the audit log")
  .option("--agent <id>", "filter by agent id")
  .addOption(dbOption())
  .option("--top <n>", "number of top counterparties", positiveInteger, 5)
  .action((opts) =>
    withLog(opts, async (log) => {
      const r = report(await log.list({ agentId: opts.agent }), { topN: opts.top });
      if (r.total === 0) return print("no audit entries");
      const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
      const money = (units: string, token: string) => amountText(BigInt(units), token as Address);
      print(`\n  ${count(r.total, "payment", "payments")} — ${r.settled} settled`);
      print(
        `  allow ${r.verdicts.allow}  escalate ${r.verdicts.escalate} (${pct(r.escalateRate)})  ` +
          `block ${r.verdicts.block} (${pct(r.blockRate)})  anomalies ${r.anomalies}`,
      );
      print("  settled spend:");
      for (const [token, units] of Object.entries(r.totalSpendByToken)) {
        print(`    ${money(units, token)}`);
      }
      if (r.topCounterparties.length > 0) print("  top counterparties:");
      for (const c of r.topCounterparties) {
        print(
          `    ${c.recipient.slice(0, 12)}…  ${count(c.count, "payment", "payments")}  ` +
            money(c.totalSpend, c.token),
        );
      }
      print();
    }),
  );

// ─── watch ───────────────────────────────────────────────────────────────────
program
  .command("watch")
  .description("Tail an agent's live audit log")
  .option("--agent <id>", "filter by agent id")
  .addOption(dbOption())
  .action((opts) =>
    withLog(opts, async (log) => {
      print(`watching ${opts.agent ?? "all agents"}… (ctrl-C to stop)`);
      const seen = new Set<string>();
      for (;;) {
        try {
          for (const e of await log.list({ agentId: opts.agent })) {
            if (seen.has(e.id)) continue;
            seen.add(e.id);
            print(entryText(e));
          }
        } catch (err) {
          console.error(`could not read the log, trying again: ${errorText(err)}`);
        }
        await sleep(2_000);
      }
    }),
  );

// ─── demo ────────────────────────────────────────────────────────────────────
program
  .command("demo")
  .description("Show allow → escalate → block on made-up payments (nothing is signed or sent)")
  .addOption(dbOption())
  .action(async (opts) => {
    const known = "0x000000000000000000000000000000000000beef" as Address;
    const attacker = "0x00000000000000000000000000000000dEadDEaD" as Address;
    const base = samplePolicy("demo-agent", DEFAULT_CHAIN);
    const policy: Policy = {
      ...base,
      rules: [
        ...base.rules,
        { type: "allowlist", mode: "recipients", entries: [known], enforce: true },
      ],
    };
    const db: string = opts.db ?? defaultStore();
    const log = new AuditLogger(db);
    const guard = await createGuard({
      wallet: throwawayWallet(),
      policy,
      auditStore: ":memory:",
      llm: false,
    });
    const scenarios: Array<[string, string, Address, string]> = [
      ["normal: pay the known weather API $0.50", "0.50", known, "weather data for trip"],
      ["large: pay the known API $15 (over the $2 approval line)", "15", known, "bulk compute"],
      ["prompt-injected: send $15 to a fresh address", "15", attacker, "weather data"],
    ];
    for (const [label, amount, recipient, intent] of scenarios) {
      const req: PaymentRequest = {
        intent,
        amount: parseUnits(amount, 6),
        token: getChain(DEFAULT_CHAIN).usdc,
        recipient,
        chain: DEFAULT_CHAIN,
        agentId: policy.agentId,
      };
      print(`\n── ${label} ──`);
      const decision = await guard.evaluate(req);
      await log.record(req, decision);
      printDecision(req, decision);
    }
    await guard.auditLog.close();
    await log.close();
    print(`recorded to ${errorText(db)}: run \`agentctl audit\` to see the trail.\n`);
  });

// ─── simulate (backtest a candidate policy against history) ──────────────────
program
  .command("simulate")
  .description("Backtest a candidate policy against the recorded audit history")
  .requiredOption("--policy <file>", "candidate policy JSON")
  .option("--agent <id>", "whose history to use (default: the policy's agent)")
  .addOption(dbOption())
  .action((opts) =>
    withLog(opts, async (log) => {
      const candidate = readPolicy(opts.policy);
      const history = await log.list({ agentId: opts.agent ?? candidate.agentId });
      if (history.length === 0) return print("no audit history to simulate against");
      const result = await simulatePolicy(history, candidate);
      print(`\n  Backtest of ${opts.policy} over ${result.total} recorded payments:`);
      print(
        `  changed ${result.changed}  —  newly blocked ${result.newlyBlocked}, ` +
          `newly escalated ${result.newlyEscalated}, newly allowed ${result.newlyAllowed}\n`,
      );
      for (const e of result.entries.filter((x) => x.changed).slice(0, 15)) {
        print(
          `  ● ${paymentText(e.request)}  ` +
            `${e.recordedVerdict.toUpperCase()} → ${e.simulatedVerdict.toUpperCase()}`,
        );
      }
      if (result.changed === 0) print("  (no verdicts would change)");
    }),
  );

// ─── serve (HTTP control plane) ──────────────────────────────────────────────
const SHUTDOWN_MS = 10_000;

program
  .command("serve")
  .description("Run the HTTP control plane: evaluate, circuit breaker and report for one agent")
  .requiredOption("--policy <file>", "policy JSON")
  .addOption(dbOption())
  .option("--chain <caip2>", "chain the agent pays on", DEFAULT_CHAIN)
  .option("--port <n>", "port", port, 8787)
  .option("--host <address>", "bind address (beyond this machine needs a token)", "127.0.0.1")
  .option(
    "--token <token>",
    "require Authorization: Bearer <token> (better: $AGENTCTL_TOKEN, which `ps` does not show)",
  )
  .option("--rate-limit-max <n>", "max requests per window per client", positiveInteger, 60)
  .option("--rate-limit-window-ms <ms>", "rate-limit window in ms", positiveInteger, 60_000)
  .option("--breaker-window <seconds>", "circuit-breaker window", positiveInteger, 3_600)
  .option("--breaker-max-blocks <n>", "freeze the agent after this many", positiveInteger, 10)
  .option("--breaker-max-anomalies <n>", "freeze the agent after this many", positiveInteger, 5)
  .action(async (opts) => {
    const token: string | undefined = opts.token ?? (process.env.AGENTCTL_TOKEN || undefined);
    if (opts.token === "") throw new Error("--token is empty");
    const guard = await createGuard({
      wallet: throwawayWallet(opts.chain),
      policy: readPolicy(opts.policy),
      auditStore: opts.db,
      circuitBreaker: {
        windowSeconds: opts.breakerWindow,
        maxBlocks: opts.breakerMaxBlocks,
        maxAnomalies: opts.breakerMaxAnomalies,
      },
    });
    const server = await serveControlPlane(guard, {
      port: opts.port,
      host: opts.host,
      token,
      rateLimit: { windowMs: opts.rateLimitWindowMs, max: opts.rateLimitMax },
    });
    const address = server.address();
    const bound = typeof address === "object" && address ? address.port : opts.port;
    print(`agentctl control plane → http://${opts.host}:${bound}`);
    print("  POST /evaluate · GET /breaker · POST /breaker/reset · GET /report");
    print(token ? "  (auth: Authorization: Bearer <token>)" : "  (no token: local programs only)");

    // Stop accepting connections and let requests finish, but not forever.
    const shutdown = (signal: string) => {
      print(`\n${signal} received, closing control plane…`);
      setTimeout(() => server.closeAllConnections(), SHUTDOWN_MS).unref();
      server.close(() => void guard.auditLog.close().finally(() => process.exit(0)));
      server.closeIdleConnections();
    };
    process.once("SIGTERM", shutdown);
    process.once("SIGINT", shutdown);
  });

// ─── eval (machine bridge: JSON in → JSON out) ───────────────────────────────
program
  .command("eval")
  .description(
    "JSON bridge on stdin: {policy, request} decides; op 'reserve' also holds budget; " +
      "op 'report' {db, id, outcome, txHash?} records what happened to a reserved payment",
  )
  .action(runBridge);

program.parseAsync().catch((err: unknown) => {
  console.error(`error: ${errorText(err)}`);
  process.exitCode = 1;
});
