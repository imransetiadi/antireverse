// Slice 43: one Express application, with Shield in front and without. It answers with everything that it was given,
// so that whatever Shield changes on the way can be seen in the answer.
import { once } from "node:events";
import { createServer, type Server } from "node:http";
import { type AddressInfo, connect } from "node:net";
import { parse as parseQuery } from "node:querystring";
import type { Shield } from "@antireverse/shield-node";
import express, { type ErrorRequestHandler, type Express, type Request, type Response } from "express";

/** What the application saw of a request. */
export interface Seen {
  handler: string;
  method: string;
  url: string;
  originalUrl: string;
  params: Record<string, string | string[]>;
  /** With brackets (`qs`). */
  query: Record<string, unknown>;
  /** As an application reads it that knows none (`querystring`, what Express does unless told otherwise). */
  plainQuery: Record<string, unknown>;
  headers: string[];
  parsedAs: string | false | null;
  body?: unknown;
  /** A field that Shield leaves on the request would show here. */
  fields: string[];
}

function seen(handler: string, req: Request, res: Response): void {
  const saw: Seen = {
    handler,
    method: req.method,
    url: req.url,
    originalUrl: req.originalUrl,
    params: req.params,
    query: req.query,
    // What `req.query` is made from, whichever parser the application chose.
    plainQuery: { ...parseQuery((req as { _parsedUrl?: { query: string | null } })._parsedUrl?.query ?? "") },
    headers: req.rawHeaders,
    parsedAs: req.is(["json", "urlencoded"]),
    body: req.body,
    fields: Object.keys(req).sort(),
  };
  res.json(saw);
}

export const ROUTES = ["/api/products/:id", "/api/admin/:id", "/api/admin", "/login", "/files/*path"] as const;

export function createShop(shield?: Shield, onRequest: () => void = () => undefined): Express {
  const app = express();
  app.use((_req, _res, next) => {
    onRequest();
    next();
  });
  app.set("query parser", "extended");
  // With any `verify` Express names another reason for a body with two things wrong with it, so that both have one.
  const verify = { verify: shield === undefined ? () => undefined : shield.verifyBody };
  if (shield !== undefined) app.use(shield.express());
  app.use(express.json({ ...verify, strict: false }));
  app.use(express.urlencoded({ ...verify, extended: true }));
  app.use(express.text({ ...verify, type: ["text/*", "application/xml"] }));
  for (const route of ROUTES) app.all(route, (req, res) => seen(route, req, res));
  if (shield !== undefined) app.use(shield.errorHandler());
  const failed: ErrorRequestHandler = (error, _req, res, next) => {
    if (res.headersSent) next(error);
    else res.status(error.status ?? 500).json({ failed: error.type ?? error.name });
  };
  app.use(failed);
  return app;
}

export interface Listening {
  /**
   * Sends the bytes on a connection of their own and gives back every byte of the answer. The client waits for it,
   * unless it `leaves` as soon as it has sent them: Node then gives up on an answer that is not ready.
   */
  send(request: Buffer, leaves?: boolean): Promise<Buffer>;
  stop(): Promise<void>;
}

export async function listen(app: Express): Promise<Listening> {
  const server: Server = createServer(app).listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  return {
    async send(request, leaves = false) {
      const socket = connect(port, "127.0.0.1");
      const answer: Buffer[] = [];
      socket.on("data", (chunk) => answer.push(chunk));
      socket.on("error", () => undefined);
      if (leaves) socket.end(request);
      else socket.write(request);
      // Node waits for the rest of a request that says it is longer than it is: the client does not wait for ever.
      const patience = setTimeout(() => socket.end(), 250);
      await once(socket, "close");
      clearTimeout(patience);
      return Buffer.concat(answer);
    },
    async stop() {
      server.close();
      server.closeAllConnections();
      await once(server, "close");
    },
  };
}
