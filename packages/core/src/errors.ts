/**
 * An error as text that is safe to print. Libraries put the full URL in their messages,
 * and RPC and webhook URLs often carry an API key in the path or query.
 */
export function errorText(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  return text.replace(/\b(https?|wss?|postgres(?:ql)?):\/\/[^\s"'<>)]+/gi, (url) => {
    const { protocol, host } = URL.parse(url) ?? {};
    return host ? `${protocol}//${host}/…` : "[url]";
  });
}
