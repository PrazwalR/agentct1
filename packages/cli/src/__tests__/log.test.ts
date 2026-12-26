import { existsSync } from "node:fs";
import { AuditLogger } from "@agentctl/core";
import { describe, expect, it } from "vitest";
import { run, until, evaluate, reserve, tamper, PAYEE, start, db } from "./harness.js";

describe("reading a log", () => {
  it.each(["audit", "report", "watch"])("%s says so when there is none", async (command) => {
    const r = await run([command], { AUDIT_DB_PATH: db });
    expect([r.code, r.stderr]).toEqual([1, expect.stringContaining(`no audit log at ${db}`)]);
    expect(existsSync(db)).toBe(false);
  });

  it("uses AUDIT_DB_PATH, records the demo there and reports on it", async () => {
    const env = { AUDIT_DB_PATH: db };
    expect((await run(["demo"], env)).code).toBe(0);
    const audit = await run(["audit"], env);
    expect(audit.code).toBe(0);
    expect(audit.stdout.match(/ALLOW|ESCALATE|BLOCK/g)).toEqual(["ALLOW", "ESCALATE", "BLOCK"]);
    expect((await run(["report"], env)).stdout).toContain("3 payments");
  });

  it("notices when every entry of an agent was deleted, until it is accepted", async () => {
    const { reply } = await reserve();
    const log = new AuditLogger(db);
    await log.resolveReservation(reply.reservationId, { success: true });
    await log.close();
    tamper("DELETE FROM audit_entries");
    const altered = await run(["audit", "--db", db]);
    expect([altered.code, altered.stdout]).toEqual([2, expect.stringMatching(/ALTERED for a:/)]);
    expect((await run(["audit", "--db", db, "--accept"])).code).toBe(1);
    expect((await run(["audit", "--db", db, "--accept", "--agent", "a"])).code).toBe(0);
    expect((await run(["audit", "--db", db])).code).toBe(0);
  });

  it("does not call a log verified when nothing was", async () => {
    await run(["demo", "--db", db]);
    const args = ["audit", "--db", db, "--verify"];
    const unset = await run(args);
    expect([unset.code, unset.stderr]).toEqual([1, expect.stringMatching(/AUDIT_ANCHOR_ADDRESS/)]);
    const env = { AUDIT_ANCHOR_ADDRESS: PAYEE, RPC_BASE_SEPOLIA: "http://127.0.0.1:1/SECRET" };
    expect((await run(args, env)).stderr).toMatch(/--operator/);
    const down = await run([...args, "--operator", PAYEE], env);
    expect(down.code).toBe(1);
    expect(down.stdout + down.stderr).not.toContain("SECRET");
  });
});

it("watch prints what is recorded while it runs", async () => {
  await run(["demo", "--db", db]);
  const w = start(["watch", "--db", db]);
  await until(() => (w.stdout.match(/demo|BLOCK/g) ?? []).length >= 1);
  await reserve().then(({ reply }) =>
    evaluate({ op: "report", db, id: reply.reservationId, outcome: "settled" }),
  );
  await until(() => w.stdout.includes("15 USDC → 0x11111111…  settled"));
});
