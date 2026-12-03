// Types of broker-answer.mjs (plain JavaScript, imported by the broker child).
export const USAGE_MEMBERS: Readonly<Record<string, "priced" | "neutral">>;
export const ANSWER_BLOCKS: Readonly<Record<string, readonly string[]>>;
export function classifyUsage(usage: unknown): {
  input_tokens: unknown;
  output_tokens: unknown;
  cache_creation_input_tokens: unknown;
  cache_read_input_tokens: unknown;
  cache_creation_1h_tokens: number;
  unpriced: string[];
  geo: string | null;
} | null;
export const FAILURE_KINDS: readonly string[];
export const NOT_SENT_KINDS: readonly string[];
export function failureDetail(error: unknown): { kind: string; status: number | null };
export function validateAnswer(
  content: unknown,
  limits: { tools: readonly string[]; inputBytesMax: number },
): { ok: true; tools: number; tool: { id: string; name: string; input: unknown } | null } | { ok: false };
