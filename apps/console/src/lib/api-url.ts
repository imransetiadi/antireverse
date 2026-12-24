import { withoutTrailingSlashes } from "@antireverse/protocol";

const DEFAULT_API_URL = "http://127.0.0.1:8787";

/** The Console's way to the API: `AR_API_URL`, or the local default. No trailing slash. */
export function apiBaseUrl(): string {
  const configured = process.env.AR_API_URL?.trim();
  return withoutTrailingSlashes(configured ? configured : DEFAULT_API_URL);
}
