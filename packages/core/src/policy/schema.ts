import { z } from "zod";
import type { Policy } from "../types.js";

/**
 * Schemas for the natural-language policy COMPILER output (what the LLM emits).
 * Amounts here are USD numbers — converted to token units by the compiler.
 * Validating the LLM response before trusting it is a hard requirement: a
 * hallucinated or malformed response must be rejected, not silently applied.
 */

const spendCapInput = z.strictObject({
  type: z.literal("spend-cap"),
  window: z.enum(["transaction", "session", "hour", "day"]),
  maxAmount: z.coerce.number().positive(),
  escalateAbove: z.coerce.number().positive().optional(),
});

const allowlistInput = z.strictObject({
  type: z.literal("allowlist"),
  mode: z.enum(["recipients", "resources"]),
  entries: z.array(z.string()).default([]),
  enforce: z.boolean().default(true),
});

const rateLimitInput = z.strictObject({
  type: z.literal("rate-limit"),
  maxPayments: z.coerce.number().int().positive(),
  windowSeconds: z.coerce.number().int().positive(),
});

const counterpartyInput = z.strictObject({
  type: z.literal("counterparty"),
  flagNewRecipients: z.boolean().default(true),
  action: z.enum(["block", "escalate", "warn"]).default("escalate"),
});

const timeWindowInput = z.strictObject({
  type: z.literal("time-window"),
  allowedHours: z.tuple([
    z.coerce.number().int().min(0).max(24),
    z.coerce.number().int().min(0).max(24),
  ]),
  action: z.enum(["block", "escalate", "warn"]).default("escalate"),
});

export const ruleInputSchema = z.discriminatedUnion("type", [
  spendCapInput,
  allowlistInput,
  rateLimitInput,
  counterpartyInput,
  timeWindowInput,
]);

export const compilerOutputSchema = z.strictObject({
  // Required: a policy without this key is a mistake, and would otherwise allow anything.
  rules: z.array(ruleInputSchema),
  anomalyThreshold: z.coerce.number().min(0).max(1).default(0.8),
  anomalyAction: z.enum(["block", "escalate"]).default("escalate"),
});

export type RuleInput = z.infer<typeof ruleInputSchema>;

const action = z.enum(["block", "escalate", "warn"]);
const hour = z.number().int().min(0).max(24);

/**
 * The policy the guard enforces. Nothing has a default here: a rule missing a field, or
 * with a misspelled one, would otherwise be skipped or never match, and allow payments
 * its author meant to stop.
 */
const policySchema = z.strictObject({
  agentId: z.string().min(1),
  rules: z.array(
    z.discriminatedUnion("type", [
      z.strictObject({
        type: z.literal("spend-cap"),
        window: z.enum(["transaction", "session", "hour", "day"]),
        maxAmount: z.bigint().nonnegative(),
        token: z.string().min(1),
        escalateAbove: z.bigint().nonnegative().optional(),
      }),
      z.strictObject({
        type: z.literal("allowlist"),
        mode: z.enum(["recipients", "resources"]),
        entries: z.array(z.string()),
        enforce: z.boolean(),
      }),
      z.strictObject({
        type: z.literal("rate-limit"),
        maxPayments: z.number().int().nonnegative(),
        windowSeconds: z.number().positive(),
      }),
      z.strictObject({
        type: z.literal("counterparty"),
        flagNewRecipients: z.boolean(),
        action,
      }),
      z.strictObject({
        type: z.literal("time-window"),
        allowedHours: z.tuple([hour, hour]),
        action,
      }),
    ]),
  ),
  anomalyThreshold: z.number().min(0),
  anomalyAction: z.enum(["block", "escalate"]),
  sourceText: z.string().optional(),
});

/** Check that a value really is a policy. Throws naming every field that is wrong. */
export function parsePolicy(value: unknown): Policy {
  const parsed = policySchema.safeParse(value);
  if (!parsed.success) throw new Error(`invalid policy: ${z.prettifyError(parsed.error)}`);
  return parsed.data as Policy;
}

/** Schema for the intent reconciler's LLM response. */
export const intentVerdictSchema = z.object({
  consistent: z.boolean(),
  concern: z.string().optional(),
});
