import { createHash, timingSafeEqual } from "node:crypto";
import {
  type IncomingMessage,
  type RequestListener,
  type Server,
  type ServerResponse,
  createServer,
} from "node:http";
import { BlockList, isIP } from "node:net";
import { type AgentGuard, type PaymentRequest, errorText, report } from "@agentctl/core";

export interface RateLimitOptions {
  windowMs: number;
  max: number;
}

export interface ControlPlaneOptions {
  /** If set, every route except /health and /ready requires `Authorization: Bearer <token>`. */
  token?: string;
  /** Per-client-IP rate limit (default 60 requests / 60s). Pass `false` to disable. */
  rateLimit?: RateLimitOptions | false;
}

export interface ServeOptions extends ControlPlaneOptions {
  port?: number;
  /** Bind address (default 127.0.0.1). Anything but this machine needs a `token`. */
  host?: string;
}

const DEFAULT_RATE_LIMIT: RateLimitOptions = { windowMs: 60_000, max: 60 };
const MAX_BODY_BYTES = 64 * 1024;

/** A problem with the request, whose message is safe to send back. */
class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function bigintReplacer(_key: string, value: unknown): unknown {
  return typeof value === "bigint" ? value.toString() : value;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body, bigintReplacer));
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new HttpError(413, "request body too large");
    chunks.push(chunk);
  }
  let body: unknown;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "the body is not valid JSON");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new HttpError(400, "the body must be a JSON object");
  }
  return body as Record<string, unknown>;
}

/** Fixed-window per-key request counter (in-process; fine for a single control-plane instance). */
class RateLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();
  private pruneAt = 0;

  constructor(private readonly opts: RateLimitOptions) {}

  allow(key: string, now = Date.now()): boolean {
    if (now >= this.pruneAt) {
      for (const [k, v] of this.hits) if (now >= v.resetAt) this.hits.delete(k);
      this.pruneAt = now + this.opts.windowMs;
    }
    const entry = this.hits.get(key);
    if (!entry || now >= entry.resetAt) {
      this.hits.set(key, { count: 1, resetAt: now + this.opts.windowMs });
      return true;
    }
    if (entry.count >= this.opts.max) return false;
    entry.count++;
    return true;
  }
}

const loopback = new BlockList();
loopback.addSubnet("127.0.0.0", 8, "ipv4");
loopback.addAddress("::1", "ipv6");

function isLoopback(host: string): boolean {
  const bare = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (bare === "localhost") return true;
  const version = isIP(bare);
  return version !== 0 && loopback.check(bare, version === 6 ? "ipv6" : "ipv4");
}

function namesThisMachine(url: string): boolean {
  return isLoopback(URL.parse(url)?.hostname ?? "");
}

function sameSecret(a: string, b: string): boolean {
  const digest = (s: string) => createHash("sha256").update(s).digest();
  return timingSafeEqual(digest(a), digest(b));
}

/**
 * With a token, only its holder gets in. Without one, only programs on this machine:
 * a web page open in a local browser can reach a loopback port too, directly (it sends an
 * Origin) or through a domain it points here (it sends that domain as Host).
 */
function authorize(req: IncomingMessage, token: string | undefined): void {
  if (token) {
    if (sameSecret(req.headers.authorization ?? "", `Bearer ${token}`)) return;
    throw new HttpError(401, "unauthorized");
  }
  const { origin, host } = req.headers;
  if ((origin && !namesThisMachine(origin)) || !namesThisMachine(`http://${host ?? ""}`)) {
    throw new HttpError(403, "without a token, only local programs may connect");
  }
}

/** The fields are only checked for type here; the guard validates what they say. */
function toPayment(guard: AgentGuard, body: Record<string, unknown>): PaymentRequest {
  const r = (body.request ?? body) as Record<string, unknown>;
  const text = (key: string, fallback?: string): string => {
    const value = r[key] ?? fallback;
    if (typeof value !== "string") throw new HttpError(400, `${key} must be a string`);
    return value;
  };
  const amount = Number.isSafeInteger(r.amount) ? String(r.amount) : text("amount");
  if (!/^\d{1,78}$/.test(amount)) {
    throw new HttpError(400, "amount must be a whole number of token units");
  }
  return {
    intent: text("intent", ""),
    amount: BigInt(amount),
    token: text("token") as `0x${string}`,
    recipient: text("recipient") as `0x${string}`,
    chain: text("chain", "eip155:84532"),
    agentId: text("agentId", guard.agentId),
    resourceUrl: r.resourceUrl === undefined ? undefined : text("resourceUrl"),
  };
}

/**
 * A Node http request handler exposing a guard's control surface. Turns the
 * in-process approval queue + circuit breaker into a remotely-drivable control
 * plane so an operator UI / CLI can list and resolve escalations, check/reset the
 * breaker, dry-run policy, and pull analytics.
 *
 *   GET  /health                       (the process is up; no auth, no rate limit)
 *   GET  /ready                        (the audit log can be read; no auth)
 *   POST /evaluate                     { request: {...} } -> { decision }
 *   GET  /approvals                    -> { pending: [...] }
 *   POST /approvals/:id/approve|deny   -> { resolved }
 *   GET  /breaker                      -> { state, counts }
 *   POST /breaker/reset                -> { state }
 *   GET  /report                       -> { report }
 *
 * Behind `createServer` of your own, bind to loopback or set a token: only
 * {@link serveControlPlane} can check that for you.
 */
export function createControlPlaneHandler(
  guard: AgentGuard,
  opts: ControlPlaneOptions = {},
): RequestListener {
  const limiter =
    opts.rateLimit === false ? undefined : new RateLimiter(opts.rateLimit ?? DEFAULT_RATE_LIMIT);
  return (req, res) => {
    handle(guard, opts, limiter, req, res).catch((err: unknown) => {
      if (err instanceof HttpError) {
        // The rest of an oversized body is not read, so the connection cannot be reused.
        if (err.status === 413) res.setHeader("connection", "close");
        return send(res, err.status, { error: err.message });
      }
      console.error(`agentctl: ${req.method} ${req.url} failed: ${errorText(err)}`);
      if (!res.headersSent) send(res, 500, { error: "internal error" });
    });
  };
}

async function handle(
  guard: AgentGuard,
  opts: ControlPlaneOptions,
  limiter: RateLimiter | undefined,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const path = (req.url ?? "/").split("?", 1)[0]!;
  const method = req.method ?? "GET";

  // Unauthenticated and unlimited so orchestrator liveness probes (which
  // typically can't send custom headers) and health monitoring always work.
  if (method === "GET" && path === "/health") return send(res, 200, { status: "ok" });

  if (limiter && !limiter.allow(req.socket.remoteAddress ?? "unknown")) {
    throw new HttpError(429, "rate limit exceeded");
  }

  if (method === "GET" && path === "/ready") {
    try {
      await guard.auditLog.reservations(guard.agentId);
      return send(res, 200, { status: "ready" });
    } catch (err) {
      console.error(`agentctl: the audit log cannot be read: ${errorText(err)}`);
      return send(res, 503, { status: "audit log unavailable" });
    }
  }

  authorize(req, opts.token);

  if (method === "POST" && path === "/evaluate") {
    const payment = toPayment(guard, await readJson(req));
    // Other processes spend from the same budget, so look at the log again first.
    await guard.refresh();
    return send(res, 200, { decision: await guard.evaluate(payment) });
  }

  if (method === "GET" && path === "/approvals") {
    return send(res, 200, { pending: guard.approvalQueue?.list() ?? [] });
  }

  const m = path.match(/^\/approvals\/([^/]+)\/(approve|deny)$/);
  if (method === "POST" && m) {
    const [, id, action] = m;
    const resolved = guard.approvalQueue?.resolve(id!, action === "approve") ?? false;
    return send(res, resolved ? 200 : 404, { resolved });
  }

  if (method === "GET" && path === "/breaker") {
    await guard.refresh();
    const b = guard.circuitBreaker;
    return send(res, 200, b ? { state: b.state(), counts: b.counts() } : { state: "disabled" });
  }
  if (method === "POST" && path === "/breaker/reset") {
    guard.resetCircuitBreaker();
    return send(res, 200, { state: guard.circuitBreaker?.state() ?? "disabled" });
  }

  if (method === "GET" && path === "/report") {
    return send(res, 200, { report: report(await guard.auditLog.list()) });
  }

  throw new HttpError(404, "not found");
}

/** Start the control plane on a port (default 8787). Rejects if it cannot listen. */
export async function serveControlPlane(
  guard: AgentGuard,
  opts: ServeOptions = {},
): Promise<Server> {
  const host = opts.host ?? "127.0.0.1";
  if (!opts.token && !isLoopback(host)) {
    throw new Error(`refusing to listen on ${host} without a token: anyone could approve payments`);
  }
  const server = createServer(createControlPlaneHandler(guard, opts));
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port ?? 8787, host, () => {
      server.off("error", reject);
      resolve(server);
    });
  });
}
