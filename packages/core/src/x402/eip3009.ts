import type { Address, Hex, LocalAccount } from "viem";
import { randomBytes } from "node:crypto";
import { getChain } from "../constants.js";
import type { PaymentRequest, SignedAuthorization } from "../types.js";

/** EIP-3009 TransferWithAuthorization typed-data structure. */
export const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

/** Cryptographically random 32-byte nonce. The token accepts each one only once. */
export function randomNonce(): Hex {
  return `0x${randomBytes(32).toString("hex")}`;
}

/**
 * Tracks issued-but-unsettled EIP-3009 nonces, so that two different payments never
 * share one: only the first to reach the chain would go through. (Reusing a nonce to
 * retry the SAME payment is what prevents paying twice; sign that without a tracker.)
 * Reserve at sign time; release on settle/expiry.
 */
export class InFlightNonceTracker {
  private readonly inflight = new Set<string>();

  /** Reserve a nonce. Throws if a supplied one is outstanding: swapping it would pay twice. */
  reserve(nonce?: Hex): Hex {
    const n = nonce ?? randomNonce();
    if (this.inflight.has(n.toLowerCase())) throw new Error(`nonce ${n} is already in flight`);
    this.inflight.add(n.toLowerCase());
    return n;
  }

  release(nonce: Hex): void {
    this.inflight.delete(nonce.toLowerCase());
  }

  has(nonce: Hex): boolean {
    return this.inflight.has(nonce.toLowerCase());
  }

  get size(): number {
    return this.inflight.size;
  }
}

export interface SignAuthorizationOptions {
  /** Validity window in seconds (default 3600 — generous for clock skew). */
  validForSeconds?: number;
  /** Override the nonce (e.g. for idempotent retries). */
  nonce?: Hex;
  /** Reserve the nonce through an in-flight tracker to prevent accidental reuse. */
  tracker?: InFlightNonceTracker;
}

/**
 * Construct + sign an EIP-3009 authorization for a payment.
 * The signature is recipient-bound and amount-bound — a facilitator can
 * broadcast it but cannot modify destination or amount.
 *
 * Does NOT settle. Used by the manual (non-x402) payment path and to produce
 * a signed authorization that can be inspected against the policy decision.
 *
 * Only for USDC: the signature is made out to the chain's USDC contract, so a request
 * for any other token would move USDC instead. Use Permit2 for those.
 */
export async function signEIP3009Authorization(
  req: PaymentRequest,
  account: LocalAccount,
  opts: SignAuthorizationOptions = {},
): Promise<SignedAuthorization> {
  const chain = getChain(req.chain);
  if (req.token.toLowerCase() !== chain.usdc.toLowerCase()) {
    throw new Error(`EIP-3009 signing supports only USDC (${chain.usdc}), not ${req.token}`);
  }
  const now = Math.floor(Date.now() / 1000);
  const authorization = {
    from: account.address,
    to: req.recipient,
    value: req.amount,
    validAfter: 0n,
    validBefore: BigInt(now + (opts.validForSeconds ?? 3600)),
    nonce: opts.tracker ? opts.tracker.reserve(opts.nonce) : (opts.nonce ?? randomNonce()),
  };

  const signature = await account.signTypedData({
    domain: chain.usdcDomain,
    types: TRANSFER_WITH_AUTHORIZATION_TYPES,
    primaryType: "TransferWithAuthorization",
    message: authorization,
  });

  return { signature, authorization, method: "eip3009" };
}

export interface InspectedAuthorization {
  from: Address;
  recipient: Address;
  amount: bigint;
  expiresAt: number;
  nonce: Hex;
}

/**
 * Decode what a signed authorization actually authorizes, BEFORE it settles.
 * Used to verify the signed recipient/amount match the approved policy decision
 * — closing the intent-vs-action gap at the signature level.
 */
export function inspectAuthorization(signed: SignedAuthorization): InspectedAuthorization {
  return {
    from: signed.authorization.from,
    recipient: signed.authorization.to,
    amount: signed.authorization.value,
    expiresAt: Number(signed.authorization.validBefore),
    nonce: signed.authorization.nonce,
  };
}
