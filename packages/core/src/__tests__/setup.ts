/**
 * Tests must not read or write whatever the developer's shell points at: a real audit log,
 * a real key directory, a real model.
 */
process.env.AUDIT_DB_PATH = ":memory:";
delete process.env.AGENTCTL_INTEGRITY_DIR;
delete process.env.ANTHROPIC_API_KEY;
delete process.env.OLLAMA_BASE_URL;
delete process.env.OLLAMA_MODEL;
