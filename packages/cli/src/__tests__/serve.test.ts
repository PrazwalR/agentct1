import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { run, until, policyFile, start, dir, db } from "./harness.js";

describe("serve", () => {
  const args = () => {
    writeFileSync(join(dir, "p.json"), policyFile(20));
    return ["serve", "--policy", "p.json", "--db", db, "--port", "0"];
  };

  it("answers with the token from the environment, then stops cleanly", async () => {
    const s = start(args(), { AGENTCTL_TOKEN: "t0ken" });
    await until(() => s.stdout.includes("(auth"));
    const url = /http:\S+/.exec(s.stdout)![0];
    expect((await fetch(`${url}/breaker`)).status).toBe(401);
    const ok = await fetch(`${url}/breaker`, { headers: { authorization: "Bearer t0ken" } });
    expect(ok.status).toBe(200);
    const closed = new Promise((done) => s.child.on("close", done));
    s.child.kill("SIGTERM");
    expect(await closed).toBe(0);
  });

  it("will not listen on every interface without a token", async () => {
    const r = await run([...args(), "--host", "0.0.0.0"]);
    expect([r.code, r.stderr]).toEqual([1, expect.stringMatching(/without a token/)]);
  });
});
