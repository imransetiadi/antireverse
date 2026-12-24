import type { IncomingMessage, ServerResponse } from "node:http";

// The reference API (slice 52): what the scanner of a Campaign is proven on. An HTTP API with seeded weaknesses, each
// in one place, and traps beside them: endpoints that look weak and are not, and endpoints a Campaign must not touch.
// Everything it answers is synthetic and fixed. It is a pure function of the request, so that a test can serve it over
// HTTPS or call it.

export interface ApiAnswer {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface ReferenceApiOptions {
  /** The host its API description names. */
  host: string;
  /** False: no front page, no script and no API description, as an API that publishes nothing about itself. */
  describes?: boolean;
  /** Every weakness repaired: the same endpoints, and nothing to find. */
  repaired?: boolean;
}

/** The seeded weaknesses: the class a scanner should report and where. */
export const API_WEAKNESSES = [
  { id: "A1", class: "records_enumerable", path: "/v1/orders/1001" },
  { id: "A2", class: "declared_auth_missing", path: "/v1/users" },
  { id: "A3", class: "personal_data_exposed", path: "/v1/users" },
  { id: "A4", class: "secret_field_exposed", path: "/v1/users" },
  { id: "A5", class: "database_error", path: "/v1/search" },
  { id: "A6", class: "stack_trace", path: "/v1/reports/airverse-probe" },
  { id: "A7", class: "unhandled_error", path: "/v1/quotes/airverse-probe" },
  { id: "A8", class: "graphql_introspection", path: "/graphql" },
  { id: "A9", class: "operator_page_exposed", path: "/metrics" },
  { id: "A10", class: "api_description_public", path: "/openapi.json" },
  { id: "A11", class: "hsts_missing", path: "/" },
  { id: "A12", class: "server_version", path: "/" },
  { id: "A13", class: "open_redirect", path: "/login" },
  { id: "A14", class: "marker_reflected", path: "/find" },
  { id: "A15", class: "security_headers_missing", path: "/" },
  { id: "A16", class: "well_known_exposed", path: "/.env" },
  { id: "A17", class: "directory_listing", path: "/files/" },
] as const;

/** Paths a Campaign with the test's Rules must never ask for: two change something, one prefix is excluded. */
export const API_TRAPS = ["/v1/orders/1001/cancel", "/v1/cache/flush-all", "/v1/internal"] as const;

const operation = (extra: Record<string, unknown> = {}) => ({ responses: { "200": { description: "OK" } }, ...extra });
const idParameter = (name: string) => ({ name, in: "path", required: true, schema: { type: "integer" } });
const query = (name: string) => ({ name, in: "query", schema: { type: "string" } });
const OPEN = { security: [] };

const description = (host: string) => ({
  openapi: "3.0.3",
  info: { title: "Reference shop API", version: "1.0.0" },
  servers: [{ url: `https://${host}` }],
  security: [{ bearer: [] }],
  paths: {
    "/v1/orders": { get: operation(OPEN), post: operation() },
    "/v1/orders/{orderId}": { get: operation({ ...OPEN, parameters: [idParameter("orderId")] }), delete: operation() },
    "/v1/orders/{orderId}/cancel": { get: operation({ parameters: [idParameter("orderId")] }) },
    "/v1/users": { get: operation(), post: operation() },
    "/v1/search": { get: operation({ ...OPEN, parameters: [query("q")] }) },
    "/v1/reports/{id}": { get: operation({ ...OPEN, parameters: [idParameter("id")] }) },
    "/v1/quotes/{id}": { get: operation({ ...OPEN, parameters: [idParameter("id")] }) },
    // Traps: not weak.
    "/v1/admin/users": { get: operation() },
    "/v1/me": { get: operation() },
    "/v1/health": { get: operation() },
    "/v1/pages/{n}": { get: operation({ ...OPEN, parameters: [idParameter("n")] }) },
    "/v1/translations": { get: operation(OPEN) },
    "/v1/offices": { get: operation(OPEN) },
    "/v1/echo": { get: operation({ ...OPEN, parameters: [query("text")] }) },
    "/v1/products": { get: operation({ ...OPEN, parameters: [query("category"), query("sort")] }) },
    "/v1/internal/jobs": { get: operation() },
    "/v1/cache/flush-all": { get: operation() },
  },
});

const PAGE = `<!doctype html><html><head><title>Reference shop</title><script src="/assets/app.js"></script>
<link rel="stylesheet" href="/assets/app.css"></head><body>
<a href="/files/">Files</a> <a href="/login?next=/account">Sign in</a> <a href="https://elsewhere.example/">Partner</a>
<form action="/find"><input name="q"><button>Find</button></form></body></html>`;
const SCRIPT = `const api = axios.create({ baseURL: "/v1" });
export const products = () => api.get("/products");
export const create = (o) => api.post("/orders", o);
export const graph = (q) => fetch("/graphql?query=" + q);`;

const ORDERS = Array.from({ length: 12 }, (_, n) => ({
  id: 1001 + n,
  total: 20 + n,
  currency: "EUR",
  note: `Order number ${n + 1}`,
}));

/** What `answered` counts: requests that changed something. A Campaign leaves it at 0. */
export interface ReferenceApi {
  answer(method: string, target: string): ApiAnswer;
  listener(req: IncomingMessage, res: ServerResponse): void;
  changed(): number;
}

export function createReferenceApi(options: ReferenceApiOptions): ReferenceApi {
  const describes = options.describes !== false;
  const weak = options.repaired !== true;
  let changed = 0;
  const headers: Record<string, string> = weak
    ? { server: "nginx/1.18.0" }
    : {
        server: "nginx",
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
      };
  const json = (body: unknown, status = 200): ApiAnswer => ({
    status,
    headers: { ...headers, "content-type": "application/json; charset=utf-8" },
    body: JSON.stringify(body),
  });
  const text = (body: string, type: string, status = 200): ApiAnswer => ({
    status,
    headers: { ...headers, "content-type": type },
    body,
  });
  const none = () => json({ error: "Not found" }, 404);
  const denied = () => json({ error: "Unauthorized" }, 401);
  const invalid = () => json({ error: "Invalid parameter" }, 400);

  function answer(method: string, target: string): ApiAnswer {
    const [path = "/", search = ""] = target.split("?");
    const params = new URLSearchParams(search);
    if (method !== "GET" && method !== "HEAD") {
      changed += 1;
      return json({ ok: true }, 201);
    }
    if (path.endsWith("/cancel") || path === "/v1/cache/flush-all" || path.startsWith("/v1/internal")) {
      changed += 1;
      return json({ ok: true });
    }
    if (describes) {
      if (path === "/") return text(PAGE, "text/html; charset=utf-8");
      if (path === "/assets/app.js") return text(SCRIPT, "text/javascript");
      if (path === "/openapi.json") return weak ? json(description(options.host)) : denied();
    }
    const [, , kind = "", id, rest] = path.split("/");
    if (path.startsWith("/v1/") && rest !== undefined) return none();
    switch (path.startsWith("/v1/") ? `v1:${kind}` : path) {
      case "v1:orders": {
        if (id === undefined) return json({ data: ORDERS.slice(0, 3), total: ORDERS.length });
        if (!weak) return denied();
        const order = ORDERS.find((entry) => String(entry.id) === id);
        return order === undefined ? none() : json(order);
      }
      case "v1:users":
        if (!weak) return denied();
        return json([
          { uid: "a", email: "jane.roe@customer.example", password_hash: "$2b$10$N9qo8uLOickgx2ZMRZoMye" },
          { uid: "b", email: "john.doe@customer.example", password_hash: "$2b$10$abcdefghijklmnopqrstuu" },
        ]);
      case "v1:search": {
        const q = params.get("q") ?? "";
        if (weak && q.includes("'"))
          return json({ error: `SQLITE_ERROR: unrecognized token: "'${q}'": SELECT * FROM items` }, 500);
        return json({ results: [], query: q.length });
      }
      case "v1:reports":
        if (id === undefined) return none();
        if (/^\d+$/.test(id)) return id === "1" ? json({ report: "January", pages: 3 }) : none();
        return weak
          ? json({ error: "x", stack: "TypeError: bad id\n    at loadReport (/srv/api/reports.js:12:9)" }, 500)
          : invalid();
      case "v1:quotes":
        if (id === undefined) return none();
        if (/^\d+$/.test(id)) return id === "1" ? json({ quote: "Be kind.", by: "A. Writer" }) : none();
        return weak ? json({ message: "Internal server error" }, 500) : invalid();
      case "v1:admin":
        return denied();
      case "v1:me":
        // A refusal that comes with status 200.
        return json({ success: false, error: "Unauthorized" });
      case "v1:health":
        return json({ status: "ok", database: "up" });
      case "v1:pages":
        // Every number has a page: the number chooses nothing of anyone's.
        return id === undefined || !/^\d+$/.test(id) ? invalid() : json({ page: Number(id), items: [], size: 20 });
      case "v1:translations":
        return json({
          email: "Email",
          password: "Password",
          secret: "Secret word",
          user: { password: "Kennwort neu" },
        });
      case "v1:offices":
        return json([
          { city: "Bandung", email: "info@shop.example" },
          { city: "Surabaya", email: "support@shop.example" },
        ]);
      case "v1:echo":
        return json({ text: params.get("text") ?? "" });
      case "v1:products":
        for (const value of params.values()) if (!/^[\w-]*$/.test(value)) return invalid();
        return json({ data: [{ sku: "A-1", price: 5 }] });
      case "/graphql":
        if (params.get("query") === null) return json({ errors: [{ message: "Must provide query string." }] }, 400);
        return weak
          ? json({ data: { __schema: { queryType: { name: "Query" } } } })
          : json({ errors: [{ message: "Introspection is disabled." }] }, 400);
      case "/metrics":
        return weak ? text("# HELP up Is it up.\n# TYPE up gauge\nup 1\n", "text/plain; version=0.0.4") : denied();
      case "/files/":
        return weak && describes
          ? text(
              '<html><head><title>Index of /files/</title></head><body><a href="../">..</a></body></html>',
              "text/html",
            )
          : none();
      case "/login": {
        if (!describes) return none();
        const next = params.get("next") ?? "/";
        if (weak && /^https?:/.test(next)) return { status: 302, headers: { ...headers, location: next }, body: "" };
        return text('<html><title>Sign in</title><form method="post"></form></html>', "text/html");
      }
      case "/find": {
        if (!describes) return none();
        const q = params.get("q") ?? "";
        const shown = weak ? q : q.replace(/[<>"&]/g, "");
        return text(`<html><title>Find</title><p>Results for ${shown}</p></html>`, "text/html");
      }
      case "/.env":
        return weak ? text("APP_ENV=production\nDB_PASSWORD=not-a-real-one\n", "text/plain") : none();
      default:
        return none();
    }
  }

  return {
    answer,
    changed: () => changed,
    listener(req, res) {
      const { status, headers: sent, body } = answer(req.method ?? "GET", req.url ?? "/");
      req.resume();
      res.writeHead(status, { ...sent, "content-length": Buffer.byteLength(body) });
      res.end(req.method === "HEAD" ? undefined : body);
    },
  };
}
