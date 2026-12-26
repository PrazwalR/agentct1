import { defineConfig } from "vitest/config";

// Every test starts the real command several times, which is slow on a busy machine.
export default defineConfig({ test: { testTimeout: 30_000 } });
