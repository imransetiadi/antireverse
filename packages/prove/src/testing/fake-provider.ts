// A fake model provider for tests (slice 15b): a loopback HTTP server that speaks the wire shape of the provider's
// Messages endpoint (`POST /v1/messages`), on a port the operating system picks. No test of this repository reaches
// a real provider, and none holds a real key: the keys tests use are made up per run (`testKey()`).
// Not part of the product: imported by tests only (`@antireverse/prove/testing`).
import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { Socket } from "node:net";

/** A key for one test run: recognisable, and worth nothing anywhere. */
export const testKey = (): string => `test-key-${randomBytes(12).toString("hex")}`;

export interface ProviderRequest {
  method: string;
  path: string;
  headers: Record<string, string | string[] | undefined>;
  /** The parsed JSON body, or null when it was not JSON. */
  body: Record<string, unknown> | null;
  /** Whether the client's socket was closed before an answer was written. */
  closed: boolean;
}

/** What the fake answers one call with: a message, an HTTP error, or nothing (`hang`: the call stays open). */
export type ProviderAnswer =
  | { content: unknown[]; stop_reason?: string | null; usage?: unknown; model?: string }
  | { status: number; error?: string }
  /** A redirect: `status` (default 307) with this `Location`. */
  | { redirect: string; status?: number }
  | "hang";

export interface FakeProvider {
  /** `http://127.0.0.1:<port>`. */
  url: string;
  requests: ProviderRequest[];
  close(): Promise<void>;
}

export const toolUse = (name: string, input: unknown, id = `toolu_${randomBytes(6).toString("hex")}`) => ({
  type: "tool_use",
  id,
  name,
  input,
});

const DEFAULT_USAGE = {
  input_tokens: 100,
  output_tokens: 20,
  cache_creation_input_tokens: 0,
  cache_read_input_tokens: 0,
};

function read(request: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", () => resolve(""));
  });
}

/** Starts the fake. `script` answers call `index` (0-based); it sees the request as the provider would. */
export async function startFakeProvider(
  script: (request: ProviderRequest, index: number) => ProviderAnswer | Promise<ProviderAnswer>,
): Promise<FakeProvider> {
  const requests: ProviderRequest[] = [];
  const sockets = new Set<Socket>();
  const server: Server = createServer(async (incoming, outgoing) => {
    const text = await read(incoming);
    let body: Record<string, unknown> | null = null;
    try {
      body = JSON.parse(text) as Record<string, unknown>;
    } catch {
      body = null;
    }
    const seen: ProviderRequest = {
      method: incoming.method ?? "",
      path: incoming.url ?? "",
      headers: incoming.headers,
      body,
      closed: false,
    };
    outgoing.on("close", () => {
      if (!outgoing.writableFinished) seen.closed = true;
    });
    const index = requests.push(seen) - 1;
    const answer = await script(seen, index);
    if (answer === "hang") return;
    if ("redirect" in answer) {
      outgoing.writeHead(answer.status ?? 307, { location: answer.redirect });
      outgoing.end();
      return;
    }
    if ("status" in answer) {
      outgoing.writeHead(answer.status, { "content-type": "application/json" });
      outgoing.end(
        JSON.stringify({ type: "error", error: { type: answer.error ?? "api_error", message: "The fake refused." } }),
      );
      return;
    }
    outgoing.writeHead(200, { "content-type": "application/json", "request-id": `req_fake_${index}` });
    outgoing.end(
      JSON.stringify({
        id: `msg_fake_${index}`,
        type: "message",
        role: "assistant",
        model: answer.model ?? (typeof body?.model === "string" ? body.model : "unknown"),
        content: answer.content,
        stop_reason: answer.stop_reason === undefined ? "tool_use" : answer.stop_reason,
        stop_sequence: null,
        usage: answer.usage === undefined ? DEFAULT_USAGE : answer.usage,
      }),
    );
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}
