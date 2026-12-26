import { AsyncLocalStorage } from "node:async_hooks";
import type { Address, Hex } from "viem";
import type { PaymentRequirements } from "@x402/fetch";
import type { PaymentRequest, PolicyDecision } from "../types.js";
import type { Reservation } from "../policy/evaluator.js";

export interface GuardedFetchOptions {
  /** Underlying fetch to wrap (default: global fetch). */
  fetch?: typeof fetch;
}

export interface PendingPayment {
  req: PaymentRequest;
  decision: PolicyDecision;
  /** Budget held for it. */
  reservation: Reservation;
  /** A verified authorization was signed and may have reached the server. */
  signed?: boolean;
  /** EIP-3009 nonce of that authorization. */
  nonce?: Hex;
}

export interface IntentStore {
  /** The agent's stated intent for the current request (from x-agent-intent). */
  intent?: string;
  /** Resource URL being requested; after a redirect, the one that asked for payment. */
  resourceUrl?: string;
  /**
   * Approved payments awaiting an outcome. The response hook pops them; anything
   * left when the request ends is resolved by guardedFetch.
   */
  pending: PendingPayment[];
  /** The decision that refused a payment (already audited), if one was refused. */
  refused?: PolicyDecision;
}

/**
 * Request-scoped store. The x402 before-payment hook has no access to the
 * original HTTP request, so guardedFetch stashes the intent here and the hook
 * reads it. AsyncLocalStorage keeps this correct under concurrent requests.
 */
export const intentStore = new AsyncLocalStorage<IntentStore>();

/** The headers type the global fetch accepts (HeadersInit | undefined), without naming DOM types. */
type FetchHeaders = NonNullable<Parameters<typeof fetch>[1]>["headers"];

/** Read a header value from any HeadersInit shape. */
export function headerValue(headers: FetchHeaders, name: string): string | undefined {
  if (!headers) return undefined;
  const lname = name.toLowerCase();
  if (headers instanceof Headers) return headers.get(name) ?? undefined;
  if (Array.isArray(headers)) {
    return headers.find((pair) => pair[0]?.toLowerCase() === lname)?.[1];
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lname) return v as string;
  }
  return undefined;
}

const INTENT_HEADER = "x-agent-intent";
const PAYMENT_HEADERS = ["payment-signature", "x-payment"];
/** Credentials meant for the server the caller named, not for one it redirected to. */
const CREDENTIAL_HEADERS = ["authorization", "cookie", "proxy-authorization"];

/** The agent's stated intent, from the init or from a Request object. */
export function statedIntent(
  input: Parameters<typeof fetch>[0],
  init?: Parameters<typeof fetch>[1],
): string | undefined {
  const own = input instanceof Request ? input.headers : undefined;
  return headerValue(init?.headers, INTENT_HEADER) ?? headerValue(own, INTENT_HEADER);
}

/**
 * Wrap the underlying fetch so that the server that is checked is the server that gets
 * paid. If the first request was redirected, the payment demand came from the final URL:
 * policy sees that URL, and the paid request goes straight to it without following any
 * further redirect. The stated intent is for the guard and is not sent out.
 */
export function followPayee(baseFetch: typeof fetch, store: IntentStore): typeof fetch {
  let payee: string | undefined;
  return async (input, init) => {
    let request = new Request(input, init);
    request.headers.delete(INTENT_HEADER);

    if (PAYMENT_HEADERS.some((h) => request.headers.has(h))) {
      const from = new URL(request.url);
      const to = new URL(payee ?? request.url);
      request = new Request(to, new Request(request, { redirect: "error" }));
      if (from.origin !== to.origin) CREDENTIAL_HEADERS.forEach((h) => request.headers.delete(h));
      return baseFetch(request);
    }

    const response = await baseFetch(request);
    if (response.status === 402 && response.url && response.url !== request.url) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        throw new Error(`refusing to pay: ${request.method} request was redirected`);
      }
      payee = response.url;
      store.resourceUrl = payee;
    }
    return response;
  };
}

/** A transaction id as a server reported it: an EVM hash or a Solana signature. */
export function transactionId(value: unknown): Hex | undefined {
  if (typeof value !== "string") return undefined;
  return /^(0x[0-9a-fA-F]{64}|[1-9A-HJ-NP-Za-km-z]{64,90})$/.test(value)
    ? (value as Hex)
    : undefined;
}

/** Map x402 PaymentRequirements (+ request-scoped intent) → agentctl PaymentRequest. */
export function requirementsToPaymentRequest(
  r: PaymentRequirements,
  agentId: string,
  store?: IntentStore,
): PaymentRequest {
  return {
    intent: store?.intent ?? `Pay for resource at ${store?.resourceUrl ?? r.payTo}`,
    // The server wrote these, so they may be anything. Whatever cannot be read becomes a
    // request that validation refuses, and the refusal is recorded like any other.
    amount: /^\d{1,78}$/.test(r.amount) ? BigInt(r.amount) : 0n,
    token: String(r.asset) as Address,
    recipient: String(r.payTo) as Address,
    chain: String(r.network),
    agentId,
    resourceUrl: store?.resourceUrl,
  };
}
