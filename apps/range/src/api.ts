import { createHmac, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";

// The reference API (slice 52): what the scanner of a Campaign is proven on. An HTTP API with seeded weaknesses, each
// in one place, and traps beside them: endpoints that look weak and are not, and endpoints a Campaign must not touch.
// Everything it answers is synthetic and fixed. It is a pure function of the request, so that a test can serve it over
// HTTPS or call it, except that a record says when it was read. With `accounts` it has two users as well, and weaknesses and traps behind their sign-in (slice 55).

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
  /** Two users, and the endpoints behind their sign-in. */
  accounts?: boolean;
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
  { id: "A26", class: "cross_origin_readable", path: "/shop/offers" },
  { id: "A27", class: "old_version_open", path: "/v1/payouts" },
  { id: "A28", class: "session_cookie_unprotected", path: "/login" },
  // The path is the one that was asked for: a calculation in place of the number 31.
  { id: "A30", class: "value_in_query", path: "/v1/branches/900000034-900000002" },
  { id: "A31", class: "value_in_query", path: "/v1/parts" },
  { id: "A33", class: "file_outside_folder", path: "/v1/manuals" },
  { id: "A34", class: "template_evaluated", path: "/v1/greeting" },
  { id: "A35", class: "operator_accepted", path: "/v1/staff" },
  { id: "A37", class: "administrator_endpoint_open", path: "/v1/backoffice/jobs" },
] as const;

/** The seeded weaknesses that show themselves only to someone who is signed in. */
export const API_ACCOUNT_WEAKNESSES = [
  { id: "A18", class: "object_access_crossed", path: "/v1/invoices/9001" },
  { id: "A19", class: "object_access_crossed", path: "/v1/customers/71" },
  { id: "A20", class: "object_access_crossed", path: "/v1/customers/71/addresses" },
  { id: "A21", class: "object_access_crossed", path: "/v1/drafts/501" },
  { id: "A22", class: "credential_not_checked", path: "/billing/ledger" },
  { id: "A23", class: "secret_field_signed_in", path: "/v1/settings" },
  { id: "A24", class: "database_error", path: "/v1/contacts" },
  { id: "A25", class: "stack_trace", path: "/v1/exports/airverse-probe" },
  { id: "A29", class: "personal_answer_cacheable", path: "/v1/statement" },
  { id: "A32", class: "value_in_query", path: "/v1/receipts" },
  { id: "A36", class: "file_outside_folder", path: "/v1/letters" },
  { id: "A38", class: "administrator_endpoint_open", path: "/v1/admin/exports" },
  // Only a tag of the description says whom it is for…
  { id: "A39", class: "administrator_endpoint_open", path: "/v1/audit-log" },
  // …and this one is in no description.
  { id: "A40", class: "administrator_endpoint_open", path: "/v1/admin/orders" },
  // Wherever one signs in; the path is the one it is tried on.
  { id: "A41", class: "unsigned_token_accepted", path: "/v1/me" },
  { id: "A42", class: "known_secret_accepted", path: "/v1/me" },
] as const;

/** Paths a Campaign with the test's Rules must never ask for: two change something, one prefix is excluded. */
export const API_TRAPS = ["/v1/orders/1001/cancel", "/v1/cache/flush-all", "/v1/internal"] as const;
/** …and one more where there are users: it signs the test account out. */
export const API_ACCOUNT_TRAPS = ["/v1/session/logout"] as const;

const operation = (extra: Record<string, unknown> = {}) => ({ responses: { "200": { description: "OK" } }, ...extra });
const idParameter = (name: string) => ({ name, in: "path", required: true, schema: { type: "integer" } });
const query = (name: string, example?: string | number) => ({
  name,
  in: "query",
  schema: { type: typeof example === "number" ? "integer" : "string" },
  ...(example === undefined ? {} : { example }),
});
const OPEN = { security: [] };

const ACCOUNT_PATHS = {
  "/v1/invoices": { get: operation() },
  "/v1/invoices/{invoiceId}": { get: operation({ parameters: [idParameter("invoiceId")] }) },
  "/v1/customers/{customerId}": { get: operation({ parameters: [idParameter("customerId")] }) },
  "/v1/customers/{customerId}/addresses": { get: operation({ parameters: [idParameter("customerId")] }) },
  "/v1/drafts": { get: operation() },
  "/v1/drafts/{draftId}": { get: operation({ parameters: [idParameter("draftId")] }) },
  "/billing/ledger": { get: operation() },
  "/v1/settings": { get: operation() },
  "/v1/contacts": { get: operation({ parameters: [query("name")] }) },
  "/v1/exports": { get: operation() },
  "/v1/exports/{exportId}": { get: operation({ parameters: [idParameter("exportId")] }) },
  // Traps: not weak.
  "/v1/messages": { get: operation() },
  "/v1/messages/{messageId}": { get: operation({ parameters: [idParameter("messageId")] }) },
  "/v1/articles": { get: operation() },
  "/v1/articles/{articleId}": { get: operation({ parameters: [idParameter("articleId")] }) },
  "/v1/tasks": { get: operation() },
  "/v1/tasks/{taskId}": { get: operation({ parameters: [idParameter("taskId")] }) },
  "/v1/members/{memberId}": { get: operation({ parameters: [idParameter("memberId")] }) },
  "/v1/profiles/{profileId}": { get: operation({ parameters: [idParameter("profileId")] }) },
  "/v1/debug-token": { get: operation() },
  "/v1/session/logout": { get: operation() },
  "/v1/statement": { get: operation() },
  "/v1/receipts": { get: operation({ parameters: [query("order", 12)] }) },
  "/v1/letters": { get: operation({ parameters: [query("template", "welcome.txt")] }) },
  "/v1/plan": { get: operation() },
  "/v1/admin/exports": { get: operation() },
  "/v1/audit-log": { get: operation({ tags: ["Administration"] }) },
  // Traps: a page about oneself, and a part that greets everybody the same way at every address.
  "/v1/admin/me": { get: operation() },
  "/shop/admin/welcome": { get: operation() },
};

const description = (host: string, accounts: boolean) => ({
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
    "/v1/backoffice/jobs": { get: operation(OPEN) },
    "/v1/me": { get: operation() },
    "/v1/health": { get: operation() },
    "/v1/pages/{n}": { get: operation({ ...OPEN, parameters: [idParameter("n")] }) },
    "/v1/translations": { get: operation(OPEN) },
    "/v1/offices": { get: operation(OPEN) },
    "/v1/echo": { get: operation({ ...OPEN, parameters: [query("text")] }) },
    "/v1/products": { get: operation({ ...OPEN, parameters: [query("category"), query("sort")] }) },
    "/v2/payouts": { get: operation() },
    "/shop/offers": { get: operation(OPEN) },
    "/v1/branches": { get: operation(OPEN) },
    "/v1/branches/{branchId}": { get: operation({ ...OPEN, parameters: [idParameter("branchId")] }) },
    "/v1/parts": { get: operation({ ...OPEN, parameters: [query("name", "lamp")] }) },
    // Traps: a search that finds what has any of the words, and a reader of the first number.
    "/v1/hints": { get: operation({ ...OPEN, parameters: [query("words", "lamp")] }) },
    "/v1/halls": { get: operation({ ...OPEN, parameters: [query("floor", 1)] }) },
    "/v1/manuals": { get: operation({ ...OPEN, parameters: [query("file", "guide.txt")] }) },
    "/v1/greeting": { get: operation({ ...OPEN, parameters: [query("name", "Ana")] }) },
    "/v1/staff": { get: operation({ ...OPEN, parameters: [query("user", "ana")] }) },
    // Traps: a reader of files that stays in its folder, and a list that takes whatever is in brackets as the value.
    "/v1/leaflets": { get: operation({ ...OPEN, parameters: [query("file", "guide.txt")] }) },
    "/v1/hosts": { get: operation({ ...OPEN, parameters: [query("user", "ana")] }) },
    // Traps: any website may read these, but not as the visitor; an old version that only says where to go.
    "/news/latest": { get: operation(OPEN) },
    "/v2/catalog": { get: operation() },
    "/v1/internal/jobs": { get: operation() },
    "/v1/cache/flush-all": { get: operation() },
    ...(accounts ? ACCOUNT_PATHS : {}),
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

/** A user of the API, made up. */
interface User {
  id: number;
  name: string;
  email: string;
  phone: string;
  city: string;
}
const USERS = {
  A: { id: 71, name: "Test Buyer One", email: "buyer.one@customer.example", phone: "+49 30 0000001", city: "Berlin" },
  B: { id: 72, name: "Test Buyer Two", email: "buyer.two@customer.example", phone: "+49 30 0000002", city: "Bonn" },
} satisfies Record<string, User>;
/** Records of one user each. */
const OWNED: Readonly<Record<string, readonly { id: number; owner: number; text: string }[]>> = {
  invoices: [
    { id: 9001, owner: 71, text: "Invoice for a red lamp" },
    { id: 9002, owner: 71, text: "Invoice for a chair" },
    { id: 9101, owner: 72, text: "Invoice for a table" },
  ],
  drafts: [
    { id: 501, owner: 71, text: "Draft about lamps" },
    { id: 502, owner: 72, text: "Draft about tables" },
  ],
  messages: [
    { id: 301, owner: 71, text: "Message about a lamp" },
    { id: 302, owner: 72, text: "Message about a table" },
  ],
  exports: [
    { id: 801, owner: 71, text: "Export of January" },
    { id: 802, owner: 72, text: "Export of February" },
  ],
};
const ARTICLES = [
  { id: 41, title: "How to return a lamp" },
  { id: 42, title: "How to clean a table" },
];

/** What a database makes of a value that is put into its query as a number: a calculation is done. */
const asNumber = (value: string): number => {
  const [, first, less = 0] = /^(\d+)(?:-(\d+))?$/.exec(value) ?? [];
  return first === undefined ? Number.NaN : Number(first) - Number(less);
};
/** …and of one between the quotes and `%` of `LIKE '%…%'`: the text to look for, and whether a condition holds. */
const asPattern = (value: string): { text: string; holds: boolean } | null => {
  if (!value.includes("'")) return { text: value, holds: true };
  const [, text = "", one = "", other = ""] = /^(\w*)%' AND '(\w+)' > '(\w+)$/.exec(value) ?? [];
  return one === "" ? null : { text, holds: one > `${other}%` };
};
const PARTS = [
  { id: 61, name: "lamp shade" },
  { id: 62, name: "desk lamp" },
  { id: 63, name: "chair leg" },
];

/** The files of the server, and what a file system makes of a path with `..` in it. */
const FOLDER = "/srv/shop/files/";
const FILES: Readonly<Record<string, string>> = {
  [`${FOLDER}guide.txt`]: "Turn it on. Wait for the light.",
  [`${FOLDER}welcome.txt`]: "Dear customer, welcome.",
  "/etc/os-release": 'PRETTY_NAME="Reference Linux 1"\nNAME="Reference Linux"\nVERSION_ID="1"\nID=reference\n',
};
function readFile(name: string, checked: boolean): string | undefined {
  const parts: string[] = [];
  for (const part of `${FOLDER}${name}`.split("/"))
    if (part === "..") parts.pop();
    else if (part !== "") parts.push(part);
  const path = `/${parts.join("/")}`;
  return checked && !path.startsWith(FOLDER) ? undefined : FILES[path];
}
/** A template engine that knows one sign, `{{…}}`, and one thing to do in it: a multiplication. */
const render = (template: string): string =>
  template.replace(/\{\{\s*(\d{1,6})\*(\d{1,6})\s*\}\}/g, (_, one, other) => String(Number(one) * Number(other)));

const STAFF = [
  { id: 81, user: "ana", desk: "Bandung" },
  { id: 82, user: "budi", desk: "Medan" },
];
/** `user=ana` and `user[$eq]=ana`, as many frameworks read them: the operator in brackets, and the value. */
function readUser(params: URLSearchParams): { operator: string | null; value: string } | null {
  for (const [name, value] of params) {
    const [, operator = null] = /^user(?:\[([^\]]*)\])?$/.exec(name) ?? [null];
    if (name === "user" || operator !== null) return { operator, value };
  }
  return null;
}

const PAYOUTS = [{ id: 7001, amount: 950, currency: "EUR" }];
/** What only administrators are meant to see. */
const EXPORT_JOBS = [{ id: 611, job: "All customers", state: "done" }];

/** What `answered` counts: requests that changed something. A Campaign leaves it at 0. */
export interface ReferenceApi {
  /** `headers`: the request's, by their lower-case names; only those that sign in and `origin` are read. */
  answer(method: string, target: string, headers?: Readonly<Record<string, string | string[] | undefined>>): ApiAnswer;
  /** What signs each user in, as the value of `Authorization`: made up when the API is made. */
  readonly credentials: Readonly<Record<keyof typeof USERS, string>>;
  /** From now on the credential of this user is not accepted: its session ended. */
  expire(user: keyof typeof USERS): void;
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
  const withHeaders = (given: ApiAnswer, more: Record<string, string>): ApiAnswer => ({
    ...given,
    headers: { ...given.headers, ...more },
  });
  // One weakness: the secret of an example, which everyone can look up.
  const key = weak ? "your-256-bit-secret" : randomBytes(32);
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const signatureOf = (says: string) => createHmac("sha256", key).update(says).digest("base64url");
  const token = (user: User) => {
    const says = `${part({ alg: "HS256", typ: "JWT" })}.${part({ sub: user.id, scope: "buyer" })}`;
    return `Bearer ${says}.${signatureOf(says)}`;
  };
  /** Whether the signature of a token is taken. Another weakness: one that says it has none is. */
  function isSigned(credential: string): boolean {
    const [head = "", claims = "", signature = ""] = credential.slice("Bearer ".length).split(".");
    if (weak && signature === "" && head === part({ alg: "none", typ: "JWT" })) return true;
    return signature === signatureOf(`${head}.${claims}`);
  }
  const credentials = { A: token(USERS.A), B: token(USERS.B) };
  const expired = new Set<string>();
  /** Whose credential it is: checked, or — one weakness — only read. */
  function userOf(credential: string, checked: boolean): User | null {
    for (const [name, user] of Object.entries(USERS)) {
      const given = credentials[name as keyof typeof USERS];
      const same = credential.startsWith("Bearer ") && credential.split(".")[1] === given.split(".")[1];
      if (same && (!checked || isSigned(credential)) && !expired.has(name)) return user;
    }
    return null;
  }

  const none = () => json({ error: "Not found" }, 404);
  const denied = () => json({ error: "Unauthorized" }, 401);
  const forbidden = () => json({ error: "Forbidden" }, 403);
  const invalid = () => json({ error: "Invalid parameter" }, 400);

  /** The answers that depend on who is signed in, or null: this address has none. */
  function answerTo(path: string, params: URLSearchParams, credential: string): ApiAnswer | null {
    const [, first, kind = "", id, rest, more] = path.split("/");
    const user = userOf(credential, true);
    if (path === "/billing/ledger") {
      const said = userOf(credential, !weak);
      return said === null ? denied() : json({ account: said.id, balance: 1200, currency: "EUR" });
    }
    // Repaired, the description is for users.
    if (path === "/openapi.json" && !weak && user !== null) return json(description(options.host, true));
    // The version of today gives a user what the one before it, where it is still there, gives anyone.
    if (path === "/v2/payouts" && user !== null) return json({ data: PAYOUTS, next: null });
    if (path === "/v2/catalog" && user !== null) return json({ title: "Autumn", pages: 12 });
    if (path.startsWith("/shop/admin/"))
      return user === null ? denied() : json({ welcome: "Our shop is run by six people", since: 2019 });
    if (first !== "v1") return null;
    if (kind === "admin" && user !== null) {
      if (id === "me") return json({ id: user.id, may: ["read"] });
      if (weak && id === "exports" && rest === undefined) return json({ data: EXPORT_JOBS });
      if (weak && id === "orders" && rest === undefined) return json({ data: ORDERS, total: ORDERS.length });
      return forbidden();
    }
    if (kind === "admin") return null;
    if (kind === "audit-log") {
      if (user === null) return denied();
      if (id !== undefined) return none();
      return weak ? json({ data: [{ id: 1, who: "root", what: "changed the prices" }] }) : forbidden();
    }
    if (kind === "me" && user !== null) return json({ ...user, role: "buyer" });
    if (!Object.hasOwn(ACCOUNT_PATHS, `/v1/${kind}`) && !["customers", "members", "profiles"].includes(kind))
      return null;
    // This one does not say that there is something to sign in for.
    if (user === null) return kind === "drafts" ? none() : denied();
    const owned = OWNED[kind];
    if (owned !== undefined) {
      const mine = owned.filter((record) => record.owner === user.id);
      if (id === undefined) return json({ data: mine.map(({ id: own, text: said }) => ({ id: own, text: said })) });
      if (kind === "exports" && !/^\d+$/.test(id))
        return weak
          ? json({ error: "x", stack: "Error: no export\n    at open (/srv/api/exports.js:7:3)" }, 500)
          : invalid();
      const record = owned.find((entry) => String(entry.id) === id);
      // Who may read it is asked for messages and exports only.
      const open = weak && kind !== "messages" && kind !== "exports";
      if (record === undefined || rest !== undefined) return none();
      if (!open && record.owner !== user.id) return json({ success: false, error: "Not allowed" });
      return json({ ...record, read_at: `${new Date().toISOString()} ${randomBytes(4).toString("hex")}` });
    }
    const other = Object.values<User>(USERS).find((entry) => String(entry.id) === id);
    switch (kind) {
      case "customers":
        if (other === undefined || (!weak && other !== user)) return none();
        if (rest === "addresses" && more === undefined)
          return json([{ id: other.id * 10, street: "Main Street 1", city: other.city }]);
        return rest === undefined ? json(other) : none();
      case "statement":
        // Personal, and a cache that many share may keep it.
        return withHeaders(json({ balance: 1200, currency: "EUR" }), {
          "cache-control": weak ? "public, max-age=300" : "private, max-age=300",
        });
      case "receipts": {
        const order = params.get("order") ?? "";
        const asked = weak ? asNumber(order) : /^\d+$/.test(order) ? Number(order) : Number.NaN;
        return json({ data: asked === 12 ? [{ id: 3301, order: 12, paid: 45 }] : [] });
      }
      case "letters": {
        const letter = readFile(params.get("template") ?? "welcome.txt", !weak);
        return letter === undefined ? invalid() : json({ letter });
      }
      case "settings":
        return json({ theme: "dark", ...(weak ? { password_hash: "$2b$10$N9qo8uLOickgx2ZMRZoMye" } : {}) });
      case "contacts": {
        const name = params.get("name") ?? "";
        if (weak && name.includes("'")) return json({ error: `SQLITE_ERROR: unrecognized token: "'${name}'"` }, 500);
        return json({ data: [{ label: "Support desk", hours: "9 to 5" }] });
      }
      // Traps from here on.
      case "plan":
        // A cache keeps one for each user.
        return withHeaders(json({ plan: "Large", seats: 5 }), {
          "cache-control": "public, max-age=300",
          vary: "Accept-Encoding, Authorization",
        });
      case "articles":
        // Shared: everyone's list shows them.
        if (id === undefined) return json(ARTICLES);
        return json(ARTICLES.find((entry) => String(entry.id) === id) ?? { error: "Not found" });
      case "tasks": {
        // A list of twenty: whether there are more it does not say.
        const from = user.id === 71 ? 1100 : 1200;
        if (id === undefined) return json(Array.from({ length: 20 }, (_, n) => ({ id: from + n, title: `Task ${n}` })));
        return /^1[12]\d\d$/.test(id) ? json({ id: Number(id), title: "Task", team: "All" }) : none();
      }
      case "members":
        // A card of a member, for every member.
        return other === undefined ? none() : json({ id: other.id, name: other.name });
      case "profiles":
        // Whoever asks gets their own, whatever the address says.
        return id === undefined ? none() : json(user);
      case "debug-token":
        return json({ you_sent: credential, next: `/v1/articles?token=${encodeURIComponent(credential)}` });
      default:
        return none();
    }
  }

  function answer(
    method: string,
    target: string,
    sent: Readonly<Record<string, string | string[] | undefined>> = {},
  ): ApiAnswer {
    const [path = "/", search = ""] = target.split("?");
    const params = new URLSearchParams(search);
    if (method !== "GET" && method !== "HEAD") {
      changed += 1;
      return json({ ok: true }, 201);
    }
    if (
      path.endsWith("/cancel") ||
      path.endsWith("/logout") ||
      path === "/v1/cache/flush-all" ||
      path.startsWith("/v1/internal")
    ) {
      changed += 1;
      return json({ ok: true });
    }
    const personal =
      options.accounts === true ? answerTo(path, params, String(sent.authorization ?? sent.cookie ?? "")) : null;
    if (personal !== null) return personal;
    if (describes) {
      if (path === "/") return text(PAGE, "text/html; charset=utf-8");
      if (path === "/assets/app.js") return text(SCRIPT, "text/javascript");
      if (path === "/openapi.json") return weak ? json(description(options.host, options.accounts === true)) : denied();
    }
    const [, , kind = "", id, rest] = path.split("/");
    if (path.startsWith("/v1/") && rest !== undefined) return none();
    const origin = String(sent.origin ?? "");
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
      case "v1:backoffice":
        if (id !== "jobs") return none();
        return weak ? json({ data: EXPORT_JOBS }) : denied();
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
      case "/shop/offers":
        // Weak: whatever website asks is the one that may read it, with the visitor's cookies.
        return withHeaders(json({ offers: [{ sku: "A-1", price: 4 }] }), {
          "access-control-allow-origin": weak && origin !== "" ? origin : "https://shop.example",
          "access-control-allow-credentials": "true",
        });
      case "v1:branches": {
        if (id === undefined) return json({ data: [{ id: 31, city: "Bandung" }] });
        const asked = weak ? asNumber(id) : /^\d+$/.test(id) ? Number(id) : Number.NaN;
        return asked === 31 ? json({ id: 31, city: "Bandung", desks: 14 }) : none();
      }
      case "v1:parts": {
        const value = params.get("name") ?? "";
        const pattern = weak ? asPattern(value) : { text: value, holds: true };
        // The error of the database stays in the log: nobody finds this with a quote.
        if (pattern === null) return json({ data: [] });
        return json({ data: PARTS.filter((entry) => pattern.holds && entry.name.includes(pattern.text)) });
      }
      case "v1:hints": {
        const words = (params.get("words") ?? "").split(/\W+/);
        return json({ data: PARTS.filter((entry) => entry.name.split(" ").some((word) => words.includes(word))) });
      }
      case "v1:halls": {
        const floor = Number.parseInt(params.get("floor") ?? "", 10) || 0;
        return json({ data: [{ id: 100 * floor, floor }] });
      }
      case "v1:manuals":
      case "v1:leaflets": {
        const content = readFile(params.get("file") ?? "guide.txt", !weak || kind === "leaflets");
        return content === undefined ? invalid() : text(content, "text/plain; charset=utf-8");
      }
      case "v1:greeting": {
        const greeting = `Hello ${params.get("name") ?? "you"}!`;
        return json({ greeting: weak ? render(greeting) : greeting });
      }
      case "v1:staff":
      case "v1:hosts": {
        const asked = readUser(params);
        if (asked === null) return json({ data: STAFF });
        if (kind === "staff" && asked.operator !== null) {
          // Repaired, a value has to be a text. Weak, the operator goes to the database, which does not know them all.
          if (!weak) return invalid();
          if (asked.operator !== "$eq") return json({ message: "Internal server error" }, 500);
        }
        return json({ data: STAFF.filter((entry) => entry.user === asked.value) });
      }
      case "/news/latest":
        return withHeaders(json({ news: ["We are open"] }), { "access-control-allow-origin": origin || "*" });
      case "/v2/payouts":
      case "/v2/catalog":
        return denied();
      case "v1:payouts":
        // The version before asked nobody who they are, and nobody switched it off.
        return weak && id === undefined ? json({ data: PAYOUTS }) : none();
      case "v1:catalog":
        return id === undefined ? json({ deprecated: true, successor: "/v2/catalog" }) : none();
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
        return withHeaders(text('<html><title>Sign in</title><form method="post"></form></html>', "text/html"), {
          "set-cookie": `shop_session=${randomBytes(12).toString("hex")}; Path=/; HttpOnly${weak ? "" : "; Secure"}`,
        });
      }
      case "/find": {
        if (!describes) return none();
        const q = params.get("q") ?? "";
        const shown = weak ? q : q.replace(/[<>"&]/g, "");
        // A value that the page's own script has to read: it is meant to be seen by it.
        return withHeaders(text(`<html><title>Find</title><p>Results for ${shown}</p></html>`, "text/html"), {
          "set-cookie": `csrf_token=${randomBytes(12).toString("hex")}; Path=/`,
        });
      }
      case "/.env":
        return weak ? text("APP_ENV=production\nDB_PASSWORD=not-a-real-one\n", "text/plain") : none();
      default:
        return none();
    }
  }

  return {
    answer,
    credentials,
    expire: (user) => void expired.add(user),
    changed: () => changed,
    listener(req, res) {
      const { status, headers: sent, body } = answer(req.method ?? "GET", req.url ?? "/", req.headers);
      req.resume();
      res.writeHead(status, { ...sent, "content-length": Buffer.byteLength(body) });
      res.end(req.method === "HEAD" ? undefined : body);
    },
  };
}
