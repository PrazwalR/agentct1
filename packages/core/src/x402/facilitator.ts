import { HTTPFacilitatorClient } from "@x402/core/http";

type Verify = HTTPFacilitatorClient["verify"];
type Settle = HTTPFacilitatorClient["settle"];

/**
 * Tries an ordered list of facilitators, falling over to the next one when a
 * call THROWS (network/HTTP error). It does NOT fail over on a returned
 * `{ success: false }`: that is a definitive settlement result, and retrying a
 * payment the primary may already have settled risks a double-spend. The
 * facilitator is a single point of failure (guide pitfall #2) — this removes it
 * for the programmatic settle path.
 *
 * A thrown settle() is ambiguous: that facilitator may have submitted the payment
 * before failing. Retrying the same authorization is safe (its nonce is single-use),
 * but a later facilitator's `success: false` may then only mean "already used", so
 * it is reported as an error rather than as a definitive failure.
 */
export class FailoverFacilitatorClient {
  private readonly clients: HTTPFacilitatorClient[];

  constructor(clients: HTTPFacilitatorClient[]) {
    if (clients.length === 0) throw new Error("FailoverFacilitatorClient needs ≥1 facilitator");
    this.clients = clients;
  }

  /** Build from URLs (primary first). */
  static fromUrls(urls: string[]): FailoverFacilitatorClient {
    return new FailoverFacilitatorClient(urls.map((url) => new HTTPFacilitatorClient({ url })));
  }

  verify(...args: Parameters<Verify>): ReturnType<Verify> {
    return this.tryAll((c) => c.verify(...args)) as ReturnType<Verify>;
  }

  settle(...args: Parameters<Settle>): ReturnType<Settle> {
    let threw = false;
    return this.tryAll(async (c) => {
      const res = await c.settle(...args).catch((err: unknown) => {
        threw = true;
        throw err;
      });
      if (threw && !res.success) {
        throw new Error(
          `settlement refused (${res.errorReason ?? "no reason"}) after another facilitator failed`,
        );
      }
      return res;
    }) as ReturnType<Settle>;
  }

  private async tryAll<R>(call: (c: HTTPFacilitatorClient) => Promise<R>): Promise<R> {
    let lastErr: unknown;
    for (const client of this.clients) {
      try {
        return await call(client);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error("all facilitators failed");
  }
}
