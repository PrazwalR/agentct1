import { errorText } from "../errors.js";

export type LLMProvider = "anthropic" | "ollama";

export interface LLMConfig {
  /** Explicit provider. Omitted: `apiKey` means anthropic, `baseUrl` ollama, else the env. */
  provider?: LLMProvider;
  /** Anthropic API key. Ignored for ollama. */
  apiKey?: string;
  /** Ollama server URL (default http://127.0.0.1:11434, or OLLAMA_BASE_URL). Ignored for anthropic. */
  baseUrl?: string;
  /** Model name. Provider-specific default if omitted. */
  model?: string;
  /** Give up after this long (default 30 s). */
  timeoutMs?: number;
}

/** The provider could not be reached or refused service, whatever was asked of it. */
export class LLMUnavailableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "LLMUnavailableError";
  }
}

export interface LLMCallParams {
  system?: string;
  prompt: string;
  maxTokens?: number;
  /** Ask the provider to constrain output to valid JSON, where supported. */
  json?: boolean;
}

const DEFAULT_ANTHROPIC_MODEL = "claude-haiku-4-5-20251001";
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_OLLAMA_MODEL = "llama3.2";
const DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434";
const ANTHROPIC_BASE_URL = "https://api.anthropic.com";

interface ResolvedLLM {
  provider: LLMProvider;
  apiKey?: string;
  baseUrl: string;
  model: string;
  timeoutMs: number;
}

/**
 * Resolve an LLMConfig into a concrete provider + credentials, or undefined if
 * nothing is configured (no key, no explicit provider/baseUrl, no relevant env
 * var). Callers use this to decide whether to skip an LLM-backed check entirely
 * rather than fail loudly — the same "gracefully unavailable" contract the
 * policy compiler and intent reconciler have always had.
 */
export function resolveLLMConfig(cfg: LLMConfig = {}): ResolvedLLM | undefined {
  const provider = cfg.provider ?? detectProvider(cfg);
  if (!provider) return undefined;
  const timeoutMs = cfg.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  if (provider === "anthropic") {
    const apiKey = cfg.apiKey ?? process.env.ANTHROPIC_API_KEY;
    if (!apiKey) return undefined;
    return {
      provider,
      apiKey,
      baseUrl: cfg.baseUrl ?? ANTHROPIC_BASE_URL,
      model: cfg.model ?? DEFAULT_ANTHROPIC_MODEL,
      timeoutMs,
    };
  }

  return {
    provider,
    baseUrl: cfg.baseUrl ?? process.env.OLLAMA_BASE_URL ?? DEFAULT_OLLAMA_BASE_URL,
    model: cfg.model ?? process.env.OLLAMA_MODEL ?? DEFAULT_OLLAMA_MODEL,
    timeoutMs,
  };
}

/**
 * What the caller passed decides before the environment does: with only a server URL
 * given, an ANTHROPIC_API_KEY that happens to be set must not be sent to that server.
 */
function detectProvider(cfg: LLMConfig): LLMProvider | undefined {
  if (cfg.apiKey) return "anthropic";
  if (cfg.baseUrl) return "ollama";
  if (process.env.ANTHROPIC_API_KEY) return "anthropic";
  return process.env.OLLAMA_BASE_URL ? "ollama" : undefined;
}

/** Parse JSON from a model response, tolerating markdown fences and text around it. */
export function extractJson(text: string): unknown {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  return JSON.parse(start >= 0 && end > start ? text.slice(start, end + 1) : text);
}

/**
 * Call the configured LLM provider and return the raw text response. Shared by
 * the policy compiler and the intent reconciler so adding a provider (e.g.
 * Ollama, for a zero-API-key local option) happens in exactly one place.
 */
export async function callLLM(cfg: LLMConfig, params: LLMCallParams): Promise<string> {
  const resolved = resolveLLMConfig(cfg);
  if (!resolved) {
    throw new Error(
      "No LLM configured — set ANTHROPIC_API_KEY, or run Ollama locally " +
        "(`ollama serve`) and set OLLAMA_BASE_URL, or pass an explicit { provider }.",
    );
  }
  return resolved.provider === "anthropic"
    ? callAnthropic(resolved, params)
    : callOllama(resolved, params);
}

async function callAnthropic(cfg: ResolvedLLM, params: LLMCallParams): Promise<string> {
  const res = await post(cfg, "/v1/messages", {
    headers: { "x-api-key": cfg.apiKey!, "anthropic-version": "2023-06-01" },
    body: {
      model: cfg.model,
      max_tokens: params.maxTokens ?? 1500,
      ...(params.system ? { system: params.system } : {}),
      messages: [{ role: "user", content: params.prompt }],
    },
  });
  const data = (await res.json()) as { content?: Array<{ type: string; text?: string }> };
  return data.content?.find((b) => b.type === "text")?.text ?? "";
}

async function callOllama(cfg: ResolvedLLM, params: LLMCallParams): Promise<string> {
  const messages = [
    ...(params.system ? [{ role: "system", content: params.system }] : []),
    { role: "user", content: params.prompt },
  ];
  const res = await post(cfg, "/api/chat", {
    body: {
      model: cfg.model,
      messages,
      stream: false,
      ...(params.json ? { format: "json" } : {}),
    },
  });
  const data = (await res.json()) as { message?: { content?: string } };
  return data.message?.content ?? "";
}

const PROVIDER_HINT: Record<LLMProvider, string> = {
  anthropic: "",
  ollama: " — is `ollama serve` running, and is the model pulled?",
};

/** Statuses that blame the content we sent rather than the service or our account. */
const REJECTED_CONTENT = new Set([400, 413, 422]);

async function post(
  cfg: ResolvedLLM,
  path: string,
  call: { headers?: Record<string, string>; body: unknown },
): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(`${cfg.baseUrl}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...call.headers },
      body: JSON.stringify(call.body),
      signal: AbortSignal.timeout(cfg.timeoutMs),
    });
  } catch (err) {
    throw new LLMUnavailableError(
      `${cfg.provider} not reachable at ${cfg.baseUrl}${PROVIDER_HINT[cfg.provider]} ` +
        `(${errorText(err)})`,
      { cause: err },
    );
  }
  if (res.ok) return res;
  const message = `${cfg.provider} call failed: ${res.status} ${(await res.text()).slice(0, 500)}`;
  throw REJECTED_CONTENT.has(res.status) ? new Error(message) : new LLMUnavailableError(message);
}
