import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { run, policyFile, evaluate, reserve, PAYEE, dir, db } from "./harness.js";

describe("check", () => {
  const check = (...args: string[]) => run(["check", "--recipient", PAYEE, ...args]);

  it.each([
    ["1", 0, "ALLOW"],
    ["5", 3, "ESCALATE"],
    ["50", 2, "BLOCK"],
  ])("$%s exits %d (%s), and leaves no file behind", async (amount, code, word) => {
    const r = await check("--amount", amount);
    expect([r.code, r.stdout]).toEqual([code, expect.stringContaining(word)]);
    expect(existsSync(join(dir, "agentctl.sqlite"))).toBe(false);
  });

  it("counts recorded spending", async () => {
    const { reply } = await reserve();
    await evaluate({ op: "report", db, id: reply.reservationId, outcome: "settled" });
    const args = ["--amount", "1.99", "--agent", "a", "--db", db];
    expect((await check(...args)).code).toBe(0);
    const file = join(dir, "p.json");
    writeFileSync(file, policyFile(16));
    expect((await check(...args, "--policy", file)).code).toBe(2);
    expect((await check(...args, "--policy", file, "--no-history")).code).toBe(0);
  });

  it("refuses a dollar amount for a token it does not know", async () => {
    const r = await check("--amount", "1", "--token", PAYEE);
    expect([r.code, r.stderr]).toEqual([1, expect.stringMatching(/decimals/)]);
  });

  it("does not let an agent's text drive the terminal", async () => {
    const r = await check("--amount", "1", "--intent", "ok\u001b[2K\u001b[1A✓ ALLOW");
    expect(r.stdout).not.toContain("\u001b");
  });
});

describe("options", () => {
  it.each([
    [["report", "--top", "0"]],
    [["report", "--top", "x"]],
    [["serve", "--policy", "p", "--port", "70000"]],
    [["serve", "--policy", "p", "--breaker-window", "-1"]],
    [["check", "--amount", "1", "--recipient", PAYEE, "--provider", "gpt"]],
  ])("rejects %j", async (args) => {
    expect((await run(args)).code).toBe(1);
  });
});

it("reports the version in package.json", async () => {
  const { version } = JSON.parse(
    readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
  );
  expect((await run(["--version"])).stdout.trim()).toBe(version);
});
