import { existsSync, readFileSync } from "node:fs";
import {
  AuditLogger,
  type LLMConfig,
  type LLMProvider,
  type Policy,
  defaultStore,
  policyFromJSON,
} from "@agentctl/core";
import { type Command, InvalidArgumentError, Option } from "commander";

export const DEFAULT_CHAIN = "eip155:84532";

export function positiveInteger(text: string): number {
  const n = Number(text);
  if (!/^\d+$/.test(text) || n < 1 || !Number.isSafeInteger(n)) {
    throw new InvalidArgumentError("must be a whole number above 0");
  }
  return n;
}

export function port(text: string): number {
  if (!/^\d{1,5}$/.test(text) || Number(text) > 65_535) {
    throw new InvalidArgumentError("must be a port number");
  }
  return Number(text);
}

export function dbOption(): Option {
  return new Option(
    "--db <file|url>",
    "audit log: a SQLite file or Postgres URL (default: $AUDIT_DB_PATH or ./agentctl.sqlite)",
  );
}

export interface LLMOptions {
  llm?: boolean;
  provider?: LLMProvider;
  ollamaUrl?: string;
  model?: string;
}

export function addLLMOptions(command: Command): Command {
  return command
    .addOption(
      new Option(
        "--provider <name>",
        "LLM provider (default: whichever the environment sets up)",
      ).choices(["anthropic", "ollama"]),
    )
    .option("--ollama-url <url>", "Ollama server URL (default http://127.0.0.1:11434)")
    .option("--model <name>", "override the provider's default model");
}

/** What is not given here is taken from the environment by the engine. */
export function llmConfig(opts: LLMOptions): LLMConfig {
  return { provider: opts.provider, baseUrl: opts.ollamaUrl, model: opts.model };
}

export function readPolicy(file: string): Policy {
  return policyFromJSON(readFileSync(file, "utf8"));
}

/** Whether `db` can be opened without creating it. */
export function dbExists(db: string): boolean {
  return /^postgres(ql)?:/.test(db) || existsSync(db);
}

/** Use an existing log. A mistyped path must not read as an empty, healthy log. */
export async function withLog<T>(
  opts: { db?: string },
  use: (log: AuditLogger) => Promise<T>,
): Promise<T> {
  const db = opts.db ?? defaultStore();
  if (!dbExists(db)) throw new Error(`no audit log at ${db}`);
  const log = new AuditLogger(db);
  try {
    return await use(log);
  } finally {
    await log.close();
  }
}
