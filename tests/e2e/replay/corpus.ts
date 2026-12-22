// The labelled traffic of the detection replay (ticket 33): attack sessions per rule pack, and one working day of
// benign sessions. Pure and seeded: the same corpus every time.
//
// The attack variants are written from published descriptions of attacks (the ticket lists the sources), not from the
// thresholds of our rules: a variant that no rule finds stays in, and lowers the recall. Where no published rate was
// found, `source` says "own choice".
import type { DetectionRuleKey } from "@antireverse/protocol";

/** Raised with every change of the sessions: a baseline is compared with a run of the same version only. */
export const CORPUS_VERSION = 1;

export interface PackDefinition {
  title: string;
  /** The managed rules that find it. Empty: no rule exists yet, and the recall is 0. */
  rules: readonly DetectionRuleKey[];
}

/** The rule packs of SDD §11, and `known-exploit` for the Virtual patches. */
export const PACKS = {
  "credential-stuffing": { title: "Credential stuffing", rules: ["credential-stuffing", "failed-signin-burst"] },
  scraping: { title: "Scraping", rules: [] },
  enumeration: { title: "Enumeration", rules: [] },
  "api-probing": { title: "API probing", rules: ["blocked-burst"] },
  "fake-accounts": { title: "Fake-account creation", rules: [] },
  "replayed-request": { title: "Replayed request", rules: ["blocked-burst"] },
  "canary-use": { title: "Canary use", rules: ["canary-touched"] },
  "known-exploit": { title: "Known exploit", rules: ["exploit-attempt"] },
  clone: { title: "Clone Beacon", rules: ["clone-origin"] },
  "tampered-client": { title: "Tampered client", rules: ["tampered-build"] },
} as const satisfies Record<string, PackDefinition>;
export type Pack = keyof typeof PACKS;
export const PACK_IDS = Object.keys(PACKS) as Pack[];

/** `shop`: the Rules the documentation recommends are published. `plain`: Shield installed, no Rule. */
export type Target = "shop" | "plain";

/** Where a decoy goes in a request; the world fills in the Build's own Canary. */
export type CanaryUse = "bearer" | "x-api-key" | "query" | "route" | "route-encoded" | "cookie" | "json-body";

/** What a request does with a captured signed order. */
export type Signing = "fresh" | "captured";

export interface HttpStep {
  kind: "http";
  /** Milliseconds from the start of the session. */
  at: number;
  client: string;
  method: "GET" | "POST" | "DELETE" | "PUT";
  path: string;
  type?: string;
  body?: string | Uint8Array;
  user?: string;
  canary?: CanaryUse;
  /** The request carries a Guard signature: of its own, or the first one of the session sent again. */
  signing?: Signing;
}
/** A report of the Clone Beacon from a page on `origin`. */
export interface BeaconStep {
  kind: "beacon";
  at: number;
  origin: string;
}
/** An attestation of Guard: what it says of the Build's files. */
export interface AttestStep {
  kind: "attest";
  at: number;
  files: "registered" | "one-changed" | "all-changed" | "no-report";
}
export type Step = HttpStep | BeaconStep | AttestStep;

export interface AttackSession {
  pack: Pack;
  variant: string;
  source: string;
  target: Target;
  steps: Step[];
}
export interface BenignSession {
  persona: string;
  target: Target;
  /** Milliseconds from the start of the day. */
  start: number;
  steps: Step[];
}

const SECOND = 1_000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const JSON_TYPE = "application/json";
const FORM_TYPE = "application/x-www-form-urlencoded";
const OWN = "own choice";

export interface Random {
  /** 0 ≤ x < 1. */
  next(): number;
  int(min: number, max: number): number;
  pick<T>(items: readonly T[]): T;
  chance(share: number): boolean;
}

/** mulberry32: small, fast, and the same on every machine. */
export function createRandom(seed: number): Random {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
  const int = (min: number, max: number) => min + Math.floor(next() * (max - min + 1));
  return { next, int, pick: (items) => items[int(0, items.length - 1)] as never, chance: (share) => next() < share };
}

/** Hands out networks, each once: `address(host)` is an address in it. */
interface Networks {
  v4(): (host?: number) => string;
  v6(): (host?: number) => string;
}
function createNetworks(random: Random): Networks {
  const used = new Set<string>();
  const fresh = (make: () => string) => {
    for (;;) {
      const network = make();
      if (used.has(network)) continue;
      used.add(network);
      return network;
    }
  };
  return {
    v4() {
      // 11.0.0.0 to 99.255.255.0: public unicast space only.
      const network = fresh(() => `${random.int(11, 99)}.${random.int(0, 255)}.${random.int(0, 255)}`);
      return (host = random.int(1, 254)) => `${network}.${host}`;
    },
    v6() {
      const network = fresh(() => `2a${random.int(10, 99)}:${random.int(1, 9_999)}:${random.int(1, 9_999)}`);
      return (host = random.int(1, 9_999)) => `${network}:${random.int(1, 9_999)}::${host}`;
    },
  };
}

const get = (at: number, client: string, path: string, user?: string): HttpStep => ({
  kind: "http",
  at,
  client,
  method: "GET",
  path,
  ...(user === undefined ? {} : { user }),
});
const post = (at: number, client: string, path: string, body: unknown, user?: string): HttpStep => ({
  kind: "http",
  at,
  client,
  method: "POST",
  path,
  type: JSON_TYPE,
  body: JSON.stringify(body),
  ...(user === undefined ? {} : { user }),
});
/** The shop accepts the password `right`. */
const login = (at: number, client: string, user: string, right: boolean): HttpStep =>
  post(at, client, "/api/login", { user, password: right ? "right" : "wrong" });

type Make = (random: Random, networks: Networks) => Step[];
interface Variant {
  name: string;
  source: string;
  make: Make;
  /** Default: `shop` only. */
  targets?: readonly Target[];
}

/**
 * `count` attempts, `perAddress` from each address, `everyMs` apart in all. `networksOf` addresses share a network
 * (data centres); 1: every address is in a network of its own (homes).
 */
const spread =
  (
    count: number,
    perAddress: number,
    everyMs: number,
    sharing: number,
    step: (at: number, client: string, n: number, random: Random) => Step,
  ): Make =>
  (random, networks) => {
    const addresses: string[] = [];
    const wanted = Math.ceil(count / perAddress);
    while (addresses.length < wanted) {
      const network = networks.v4();
      for (let host = 1; host <= sharing && addresses.length < wanted; host++) addresses.push(network(host));
    }
    return Array.from({ length: count }, (_, n) =>
      step(n * everyMs, addresses[n % addresses.length] as string, n, random),
    );
  };

/** One stolen pair after another; 1 % of them work (Shape Security: 0.2 to 2 %). */
const stolenPair = (at: number, client: string, n: number, random: Random) =>
  login(at, client, `victim-${n}`, random.chance(0.01));
const BOTH: readonly Target[] = ["shop", "plain"];

const SCANNER_PATHS = [
  "/.env",
  "/.git/config",
  "/wp-login.php",
  "/phpmyadmin/",
  "/actuator/env",
  "/server-status",
  "/api/v1/users",
  "/api/internal/debug",
  "/graphql",
  "/swagger.json",
  "/backup.zip",
  "/config.json",
  "/api/admin/users",
  "/api/admin/export",
  "/console",
  "/debug/pprof",
];

const encodeBrackets = (text: string) => text.replaceAll("[", "%5B").replaceAll("]", "%5D");
const encodeLetters = (text: string) =>
  text.replace(/[a-z_]/g, (letter) => `%${letter.charCodeAt(0).toString(16).toUpperCase()}`);
const jsonEscaped = (text: string) =>
  text.replace(/[a-z_]/g, (letter) => `\\u${letter.charCodeAt(0).toString(16).padStart(4, "0")}`);
const utf16 = (text: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);

const exploit = (request: {
  method: "GET" | "POST";
  path: string;
  type?: string;
  body?: string | Uint8Array;
}): Make => {
  return (_random, networks) => {
    const client = networks.v4()();
    // Looks around first, as a tool does, then sends the exploit once.
    return [get(0, client, "/"), { kind: "http", at: 2 * SECOND, client, ...request }];
  };
};
const CVE = "advisory's proof of concept";

const ATTACKS: Record<Pack, readonly Variant[]> = {
  "credential-stuffing": [
    { name: "one address, fast", source: "OWASP OAT-008", targets: BOTH, make: spread(400, 400, 500, 1, stolenPair) },
    {
      name: "data centres, 30 per address",
      source: "Castle, 4-day mobile attack",
      targets: BOTH,
      make: spread(600, 30, SECOND, 10, stolenPair),
    },
    {
      name: "homes, 5 per address",
      source: "Castle, 6-day attack",
      targets: BOTH,
      make: spread(600, 5, SECOND, 1, stolenPair),
    },
    {
      name: "routers, 3 per address",
      source: "Cequence and KPMG",
      targets: BOTH,
      make: spread(600, 3, SECOND, 1, stolenPair),
    },
    {
      name: "homes, 1.2 per address",
      source: "DataDome",
      targets: BOTH,
      make: spread(600, 1.2, SECOND, 1, stolenPair),
    },
    {
      name: "one address, once a minute",
      source: `OWASP OAT-007; rate: ${OWN}`,
      targets: BOTH,
      make: spread(240, 240, MINUTE, 1, stolenPair),
    },
    {
      name: "one account, guesses",
      source: `OWASP OAT-007; rate: ${OWN}`,
      targets: BOTH,
      make: spread(200, 200, 3 * SECOND, 1, (at, client) => login(at, client, "admin", false)),
    },
  ],
  scraping: [
    {
      name: "every product, fast",
      source: `OWASP OAT-011; rate: ${OWN}`,
      make: spread(600, 600, 200, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`)),
    },
    {
      name: "every product, slowly",
      source: `OWASP OAT-011; rate: ${OWN}`,
      make: spread(600, 600, 4 * SECOND, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`)),
    },
    {
      name: "every page of the list, data centres",
      source: `OWASP OAT-011; rate: ${OWN}`,
      make: spread(600, 30, 500, 10, (at, client, n) => get(at, client, `/products?page=${n + 1}`)),
    },
    {
      name: "every product, homes",
      source: `OWASP OAT-011; rate: ${OWN}`,
      make: spread(600, 5, 500, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`)),
    },
  ],
  enumeration: [
    {
      name: "orders of others, refused, fast",
      source: `OWASP API1:2023; rate: ${OWN}`,
      make: spread(300, 300, 500, 1, (at, client, n) => get(at, client, `/api/orders/${5_000 + n}`, "user-1")),
    },
    {
      name: "invoices of others, served, fast",
      source: `OWASP API1:2023; rate: ${OWN}`,
      make: spread(300, 300, 500, 1, (at, client, n) => get(at, client, `/api/invoices/${5_000 + n}`, "user-1")),
    },
    {
      name: "invoices of others, served, slowly",
      source: `OWASP API1:2023; rate: ${OWN}`,
      make: spread(200, 200, 20 * SECOND, 1, (at, client, n) =>
        get(at, client, `/api/invoices/${5_000 + n}`, "user-1"),
      ),
    },
    {
      name: "orders of others, homes",
      source: `OWASP API1:2023; rate: ${OWN}`,
      make: spread(300, 5, SECOND, 1, (at, client, n) => get(at, client, `/api/orders/${5_000 + n}`, "user-1")),
    },
  ],
  "api-probing": [
    {
      name: "a scanner's word list, fast",
      source: `OWASP OAT-014; rate: ${OWN}`,
      make: spread(320, 320, 200, 1, (at, client, n) =>
        get(at, client, `${SCANNER_PATHS[n % SCANNER_PATHS.length]}?n=${n}`),
      ),
    },
    {
      name: "a scanner's word list, slowly",
      source: `OWASP OAT-014; rate: ${OWN}`,
      make: spread(320, 320, 15 * SECOND, 1, (at, client, n) =>
        get(at, client, `${SCANNER_PATHS[n % SCANNER_PATHS.length]}?n=${n}`),
      ),
    },
    {
      name: "the admin area, word by word",
      source: `OWASP OAT-014; rate: ${OWN}`,
      make: spread(150, 150, SECOND, 1, (at, client, n) => get(at, client, `/api/admin/item-${n}`)),
    },
    {
      name: "a scanner's word list, data centres",
      source: `OWASP OAT-014; rate: ${OWN}`,
      make: spread(320, 16, 500, 10, (at, client, n) =>
        get(at, client, `${SCANNER_PATHS[n % SCANNER_PATHS.length]}?n=${n}`),
      ),
    },
    {
      name: "methods and broken bodies",
      source: `OWASP OAT-014; rate: ${OWN}`,
      make: spread(200, 200, SECOND, 1, (at, client, n) => ({
        kind: "http",
        at,
        client,
        method: n % 2 === 0 ? "DELETE" : "PUT",
        path: `/api/products/${n}`,
        type: JSON_TYPE,
        body: '{"id":',
      })),
    },
  ],
  "fake-accounts": [
    {
      name: "one address, fast",
      source: `OWASP OAT-019; rate: ${OWN}`,
      make: spread(200, 200, SECOND, 1, (at, client, n) => post(at, client, "/api/accounts", { user: `new-${n}` })),
    },
    {
      name: "data centres",
      source: `OWASP OAT-019; rate: ${OWN}`,
      make: spread(200, 10, 3 * SECOND, 10, (at, client, n) => post(at, client, "/api/accounts", { user: `new-${n}` })),
    },
    {
      name: "homes, one or two per address",
      source: `OWASP OAT-019; rate: ${OWN}`,
      make: spread(200, 1.5, 3 * SECOND, 1, (at, client, n) => post(at, client, "/api/accounts", { user: `new-${n}` })),
    },
  ],
  "replayed-request": [
    {
      name: "one captured order, 60 times",
      source: `SECURITY TA-06; count: ${OWN}`,
      make: spread(60, 60, SECOND, 1, (at, client) => ({ ...order(at, client), signing: "captured" })),
    },
    {
      name: "one captured order, three times",
      source: `SECURITY TA-06; count: ${OWN}`,
      make: spread(4, 4, 5 * SECOND, 1, (at, client) => ({ ...order(at, client), signing: "captured" })),
    },
    {
      name: "one captured order, an hour later",
      source: `SECURITY TA-06; count: ${OWN}`,
      make: spread(40, 40, 2 * SECOND, 1, (at, client, n) => ({
        ...order(n === 0 ? 0 : at + HOUR, client),
        signing: "captured",
      })),
    },
    {
      name: "one captured order, data centres",
      source: `SECURITY TA-06; count: ${OWN}`,
      make: spread(60, 3, SECOND, 10, (at, client) => ({ ...order(at, client), signing: "captured" })),
    },
  ],
  "canary-use": (["bearer", "x-api-key", "query", "route", "route-encoded", "cookie", "json-body"] as const).map(
    (canary): Variant => ({
      name: `decoy: ${canary}`,
      source: `SDD §10; places: ${OWN}`,
      make: (_random, networks) => {
        const client = networks.v4()();
        return [
          get(0, client, "/"),
          canary === "json-body"
            ? { ...post(SECOND, client, "/api/comments", {}), canary }
            : { ...get(SECOND, client, "/api/products/1"), canary },
        ];
      },
    }),
  ),
  "known-exploit": [
    {
      name: "qs, query",
      source: CVE,
      make: exploit({ method: "GET", path: "/search?a[__proto__]b&a[__proto__]&a[length]=100000000" }),
    },
    {
      name: "qs, query, encoded brackets",
      source: CVE,
      make: exploit({
        method: "GET",
        path: `/search?${encodeBrackets("a[__proto__]b&a[__proto__]&a[length]=100000000")}`,
      }),
    },
    {
      name: "qs, query, every letter encoded",
      source: CVE,
      make: exploit({ method: "GET", path: `/search?a%5B${encodeLetters("__proto__")}%5D=x&a%5Blength%5D=100000000` }),
    },
    {
      name: "qs, form body, encoded",
      source: CVE,
      make: exploit({
        method: "POST",
        path: "/api/comments",
        type: FORM_TYPE,
        body: encodeBrackets("a[__proto__]b&a[__proto__]&a[length]=100000000"),
      }),
    },
    {
      name: "lodash, constructor.prototype",
      source: CVE,
      make: exploit({
        method: "POST",
        path: "/api/comments",
        type: JSON_TYPE,
        body: '{"constructor":{"prototype":{"isAdmin":true}}}',
      }),
    },
    {
      name: "lodash, __proto__, JSON escapes",
      source: CVE,
      make: exploit({
        method: "POST",
        path: "/api/comments",
        type: JSON_TYPE,
        body: `{"${jsonEscaped("__proto__")}":{"polluted":"yes"}}`,
      }),
    },
    {
      name: "lodash, __proto__, UTF-16",
      source: CVE,
      make: exploit({
        method: "POST",
        path: "/api/comments",
        type: `${JSON_TYPE}; charset=utf-16`,
        body: utf16('{"__proto__":{"polluted":"yes"}}'),
      }),
    },
    {
      name: "lodash, a path",
      source: CVE,
      make: exploit({
        method: "POST",
        path: "/api/comments",
        type: JSON_TYPE,
        body: '{"paths":["__proto__.polluted"],"values":["yes"]}',
      }),
    },
    {
      name: "xml2js",
      source: CVE,
      make: exploit({
        method: "POST",
        path: "/api/import",
        type: "application/xml",
        body: "<root><__proto__><polluted>yes</polluted></__proto__></root>",
      }),
    },
  ],
  clone: [
    { name: "another domain", source: "SDD §10", make: beaconFrom((n) => `https://shop-login-${n}.example.net`) },
    { name: "a look-alike domain", source: "SDD §10", make: beaconFrom((n) => `https://shop.example.co-${n}.net`) },
    { name: "without TLS", source: "SDD §10", make: beaconFrom((n) => `http://shop-${n}.example.org`) },
    { name: "a bare address", source: "SDD §10", make: beaconFrom((n) => `http://203.0.113.${(n % 250) + 1}`) },
    { name: "our name, another port", source: "SDD §10", make: beaconFrom((n) => `https://shop.example:${8_000 + n}`) },
  ],
  "tampered-client": [
    { name: "one file changed", source: "SECURITY TA-03", make: attested("one-changed") },
    { name: "every file changed", source: "SECURITY TA-03", make: attested("all-changed") },
    { name: "the report removed", source: "SECURITY TA-03", make: attested("no-report") },
    { name: "the registered hashes reported", source: "SECURITY TA-03", make: attested("registered") },
  ],
};

function order(at: number, client: string): HttpStep {
  return post(at, client, "/api/orders", { product: 7, quantity: 1 }, "user-1");
}
function beaconFrom(origin: (n: number) => string): Make {
  return (random) => [{ kind: "beacon", at: 0, origin: origin(random.int(1, 900)) }];
}
function attested(files: AttestStep["files"]): Make {
  return () => [{ kind: "attest", at: 0, files }];
}

/** Sessions of each variant and target: the light ones often, so that no pack rests on a handful of sessions. */
const REPEATS: Record<Pack, number> = {
  "credential-stuffing": 2,
  scraping: 3,
  enumeration: 4,
  "api-probing": 4,
  "fake-accounts": 5,
  "replayed-request": 6,
  "canary-use": 4,
  "known-exploit": 3,
  clone: 3,
  "tampered-client": 5,
};

export function attackSessions(seed: number, packs: readonly Pack[] = PACK_IDS): AttackSession[] {
  const sessions: AttackSession[] = [];
  for (const pack of packs) {
    // A stream of its own per pack: a change to one set does not move the others.
    const random = createRandom(seed + 1_000 * (PACK_IDS.indexOf(pack) + 1));
    const networks = createNetworks(random);
    for (const variant of ATTACKS[pack]) {
      for (const target of variant.targets ?? (["shop"] as const)) {
        for (let n = 0; n < REPEATS[pack]; n++) {
          sessions.push({
            pack,
            variant: variant.name,
            source: variant.source,
            target,
            steps: variant.make(random, networks),
          });
        }
      }
    }
  }
  return sessions;
}

// --- The benign day ---------------------------------------------------------------------------------------------

/** The share of login attempts that fail for real users (Shape Security: 73 to 79 % succeed). */
const MISTYPED = 0.25;
const DAY = 8 * HOUR;

const COMMENTS: readonly { type: string; body: string }[] = [
  { type: JSON_TYPE, body: '{"text":"How do I read __proto__ in JavaScript?"}' },
  { type: JSON_TYPE, body: '{"text":"The constructor of the prototype was late.","tags":["constructor","prototype"]}' },
  { type: FORM_TYPE, body: "text=see+obj%5B__proto__%5D+in+the+manual&rating=5" },
  { type: JSON_TYPE, body: '{"path":"/src/constructor/prototype.ts","line":12}' },
  { type: JSON_TYPE, body: '{"text":"Great lantern, thank you!"}' },
];

/** The steps of one person, at `client`. */
type Persona = (random: Random, client: string, user: string) => Step[];

const browse: Persona = (random, client) => {
  const steps: Step[] = [get(0, client, "/")];
  let at = 0;
  for (let n = random.int(3, 14); n > 0; n--) {
    at += random.int(3, 40) * SECOND;
    const what = random.next();
    if (what < 0.55) steps.push(get(at, client, `/api/products/${random.int(1, 800)}`));
    else if (what < 0.75) steps.push(get(at, client, `/products?page=${random.int(1, 9)}`));
    else if (what < 0.97) steps.push(get(at, client, `/search?q=${random.pick(["rope", "lantern", "a+b", "map"])}`));
    else steps.push(get(at, client, `/old-page-${random.int(1, 50)}`));
  }
  return steps;
};
/** Logs in (a quarter of the attempts fail), looks at orders and buys. */
const customer: Persona = (random, client, user) => {
  const steps: Step[] = [get(0, client, "/")];
  let at = 8 * SECOND;
  for (let tries = 0; tries < 5; tries++) {
    const right = !random.chance(MISTYPED);
    steps.push(login(at, client, user, right));
    at += random.int(5, 25) * SECOND;
    if (right) break;
  }
  const id = Number(user.slice(5));
  for (let n = random.int(1, 6); n > 0; n--) {
    steps.push(get(at, client, `/api/orders/${random.int(0, 4) * 1_000 + id}`, user));
    at += random.int(4, 30) * SECOND;
  }
  if (random.chance(0.6)) steps.push({ ...order(at, client), user, signing: "fresh" });
  return steps;
};
/** Cannot remember the password: up to nine wrong ones in a few minutes, then gives up or gets it. */
const forgetful: Persona = (random, client, user) => {
  const steps: Step[] = [];
  let at = 0;
  for (let n = random.int(4, 9); n > 0; n--) {
    steps.push(login(at, client, user, false));
    at += random.int(8, 40) * SECOND;
  }
  if (random.chance(0.5)) steps.push(login(at, client, user, true));
  return steps;
};
/** An open tab whose session has expired: the page keeps asking and gets 401 until the person comes back. */
const expiredTab: Persona = (random, client, user) => {
  const steps: Step[] = [];
  let at = 0;
  for (let n = random.int(5, 20); n > 0; n--) {
    steps.push(get(at, client, "/api/session?expired=1", user));
    at += 30 * SECOND;
  }
  steps.push(login(at, client, user, true));
  return steps;
};
const writer: Persona = (random, client, user) => {
  const { type, body } = random.pick(COMMENTS);
  return [
    get(0, client, "/api/products/3"),
    get(20 * SECOND, client, "/search?q=__proto__&sort[name]=asc"),
    { kind: "http", at: 60 * SECOND, client, method: "POST", path: "/api/comments", type, body, user },
  ];
};
/** Wants an account and picks a name that is taken once. */
const newcomer: Persona = (random, client) => [
  get(0, client, "/"),
  post(30 * SECOND, client, "/api/accounts", { user: "taken" }),
  post(55 * SECOND, client, "/api/accounts", { user: `new-${random.int(1, 1_000_000)}` }),
];
/** Follows an old bookmark into the admin area. */
const curious: Persona = (random, client) =>
  Array.from({ length: random.int(1, 3) }, (_, n) => get(n * 9 * SECOND, client, "/api/admin/reports"));

const PEOPLE: readonly [name: string, share: number, persona: Persona][] = [
  ["visitor", 0.5, browse],
  ["customer", 0.3, customer],
  ["forgot the password", 0.05, forgetful],
  ["expired tab", 0.05, expiredTab],
  ["writer", 0.04, writer],
  ["newcomer", 0.05, newcomer],
  ["old bookmark", 0.01, curious],
];
function person(random: Random): [string, Persona] {
  let left = random.next();
  for (const [name, share, persona] of PEOPLE) {
    left -= share;
    if (left < 0) return [name, persona];
  }
  return ["visitor", browse];
}

/** Benign sessions of the whole day. With none of 3,000 flagged, the true rate is under 0.1 % (95 % confidence). */
export const BENIGN_SESSIONS = 3_000;

export function benignSessions(seed: number, count: number = BENIGN_SESSIONS): BenignSession[] {
  const random = createRandom(seed);
  const networks = createNetworks(random);
  const sessions: BenignSession[] = [];
  let users = 0;
  const target = (): Target => (sessions.length % 2 === 0 ? "shop" : "plain");
  const add = (persona: string, make: Persona, client: string, start: number, on: Target = target()) => {
    users = (users + 1) % 1_000;
    sessions.push({ persona, target: on, start, steps: make(random, client, `user-${users}`) });
  };

  // People who share one network, on both targets. An office starts work within an hour; a campus and a mobile
  // carrier's shared addresses are busy all day.
  const share = count / BENIGN_SESSIONS;
  const groups: [name: string, people: number, from: number, to: number, hosts: number][] = [
    ["office", 80, 0, HOUR, 1],
    ["campus", 250, 0, DAY, 200],
    ["mobile carrier", 250, 0, DAY, 4],
  ];
  for (const on of ["shop", "plain"] as const) {
    for (const [name, people, from, to, hosts] of groups) {
      const network = networks.v4();
      for (let n = 0; n < Math.round(people * share); n++) {
        const [who, persona] = name === "office" ? (["customer", customer] as const) : person(random);
        add(`${name}: ${who}`, persona, network(random.int(1, hosts)), random.int(from, to), on);
      }
    }
    // Machines that mean no harm.
    const crawler = networks.v4()();
    add(
      "crawler",
      () => Array.from({ length: 400 }, (_, n) => get(n * 10 * SECOND, crawler, `/api/products/${(n * 7) % 900}`)),
      crawler,
      HOUR,
      on,
    );
    const monitor = networks.v4()();
    add("monitor", () => Array.from({ length: 480 }, (_, n) => get(n * MINUTE, monitor, "/")), monitor, 0, on);
    const partner = networks.v4()();
    add(
      "partner's export",
      () => Array.from({ length: 300 }, (_, n) => get(n * SECOND, partner, `/api/products/${n + 1}`, "user-7")),
      partner,
      2 * HOUR,
      on,
    );
  }
  // Pages on the allowed origin, a developer's machine, and Guard's report of the files as they were registered.
  for (let n = 0; n < Math.round(60 * share); n++) {
    const origin = random.pick(["https://shop.example", "http://localhost:5173", "https://shop.example."]);
    sessions.push({
      persona: "page report",
      target: "shop",
      start: random.int(0, DAY),
      steps: [
        { kind: "beacon", at: 0, origin },
        { kind: "attest", at: SECOND, files: "registered" },
      ],
    });
  }
  while (sessions.length < count) {
    const [name, persona] = person(random);
    add(name, persona, random.chance(0.3) ? networks.v6()() : networks.v4()(), random.int(0, DAY));
  }
  return sessions;
}
