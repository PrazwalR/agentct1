# @agentctl/core

Policy, observability and audit for AI-agent x402 payments: decides allow, escalate or block before the
wallet signs, and records every decision in a tamper-evident log.

```ts
import { createGuard, ViemAdapter } from "@agentctl/core";
import { createGuardedFetch } from "@agentctl/core/x402";
```

Usage, limits and the trust model are in the README of the repository, `PrazwalR/agentct1`.
