import { describe, expect, it } from "vitest";
import { policy, request, evaluate, reserve, db } from "./harness.js";

describe("eval", () => {
  it("decides without remembering, or reserves in a shared log", async () => {
    for (let i = 0; i < 2; i++) {
      expect((await evaluate({ policy, request })).reply.verdict).toBe("allow");
    }
    expect((await reserve()).reply.reservationId).toBeDefined();
    expect((await reserve()).reply.verdict).toBe("block");
  });

  it("uses the reservation id it is given, so a caller can report without the reply", async () => {
    const id = "3f0c9a52-5f0e-4c55-9f43-1b8f6a1d2c3e";
    expect((await reserve({ id })).reply.reservationId).toBe(id);
    expect((await evaluate({ op: "report", db, id, outcome: "failed" })).code).toBe(0);
    expect((await reserve()).reply.verdict).toBe("allow");
  });

  it.each([
    ["an unknown op", { op: "pay" }],
    ["no request", { policy }],
    ["a fractional amount", { policy, request: { ...request, amount: "1.5" } }],
    ["reserve without a db", { op: "reserve", policy, request }],
    ["an inherited word as outcome", { op: "report", db: "x", id: "1", outcome: "constructor" }],
  ])("rejects %s", async (_what, message) => {
    const r = await evaluate(message);
    expect([r.code, r.stderr]).toEqual([1, expect.stringMatching(/^error: /)]);
  });
});
