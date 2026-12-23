// The labelled traffic of the detection replay (ticket 33): attack sessions per rule pack, and one working day of
// benign sessions. Pure and seeded: the same corpus every time.
//
// The attack variants are written from published descriptions of attacks (the ticket lists the sources), not from the
// thresholds of our rules: a variant that no rule finds stays in, and lowers the recall. `source` says what the source
// gives; every rate, count or sharing of networks that is ours and not the source's is marked "own choice" there.
import type { DetectionRuleKey } from "@antireverse/protocol";

/** Raised with every change of the sessions: a baseline is compared with a run of the same version only. */
export const CORPUS_VERSION = 9;

/** `shop`: the Rules the documentation recommends are published. `plain`: Shield installed, no Rule. */
export type Target = "shop" | "plain";
const BOTH = ["shop", "plain"] as const;

export interface PackDefinition {
  title: string;
  /** The managed rules that find it. Empty: no rule exists yet, and the recall is 0. */
  rules: readonly DetectionRuleKey[];
  /** What a session must send, and where, for one of the rules to be able to flag it. */
  evidence: Step["kind"];
  on: readonly Target[];
}

/** The rule packs of SDD §11, and `known-exploit` for the Virtual patches. */
export const PACKS = {
  "credential-stuffing": {
    title: "Credential stuffing",
    rules: ["credential-stuffing", "failed-signin-burst", "distributed-stuffing"],
    evidence: "http",
    on: BOTH,
  },
  scraping: { title: "Scraping", rules: ["scraping"], evidence: "http", on: BOTH },
  enumeration: { title: "Enumeration", rules: ["enumeration"], evidence: "http", on: BOTH },
  // Nothing is blocked, and no Build is registered, on `plain`.
  "api-probing": { title: "API probing", rules: ["blocked-burst"], evidence: "http", on: ["shop"] },
  "fake-accounts": { title: "Fake-account creation", rules: ["fake-accounts"], evidence: "http", on: BOTH },
  "replayed-request": {
    title: "Replayed request",
    rules: ["replayed-request", "blocked-burst"],
    evidence: "http",
    on: ["shop"],
  },
  "canary-use": { title: "Canary use", rules: ["canary-touched"], evidence: "http", on: ["shop"] },
  "known-exploit": { title: "Known exploit", rules: ["exploit-attempt"], evidence: "http", on: ["shop"] },
  clone: { title: "Clone Beacon", rules: ["clone-origin"], evidence: "beacon", on: ["shop"] },
  "tampered-client": { title: "Tampered client", rules: ["tampered-build"], evidence: "attest", on: ["shop"] },
} as const satisfies Record<string, PackDefinition>;
export type Pack = keyof typeof PACKS;
export const PACK_IDS = Object.keys(PACKS) as Pack[];

/** Where a decoy goes in a request; the world fills in the Build's own Canary. */
export const CANARY_USES = [
  "bearer",
  "basic",
  "x-api-key",
  "x-auth-token",
  "query",
  "query-token",
  "route",
  "route-encoded",
  "cookie",
  "json-body",
  "form-body",
] as const;
/** `quoted-*`: the line of the bundle that holds the decoy key, as text. That is no use of it. */
export type CanaryUse = (typeof CANARY_USES)[number] | "quoted-report" | "quoted-post";

/** What a request does with a captured signed order. */
export type Signing = "fresh" | "captured";

/**
 * What becomes of the answer: the connection breaks before it, or the App says 503, or it asks for the same request once
 * more, with a 401 (`who`) or a redirect to the same address (`back`).
 */
export type Fate = "dropped" | "unavailable" | "who" | "back";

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
  /** The request carries a Guard signature: of its own, or that of the same request of the session sent again. */
  signing?: Signing;
  fate?: Fate;
}
/** A report of the Clone Beacon from a page on `origin`. */
export interface BeaconStep {
  kind: "beacon";
  at: number;
  origin: string;
  /** What the page's address says of Google Translate (`g` of the report); "," when it says nothing. */
  google?: string;
}
/** An attestation of Guard: what it says of the Build's files. */
export interface AttestStep {
  kind: "attest";
  at: number;
  files: "registered" | "some-skipped" | "one-changed" | "all-changed" | "no-report";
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
  /**
   * A session made to test this pack: it counts for the others only when they flag it. It says nothing about their
   * rules, and would only make their rates look better.
   */
  madeFor?: Pack | undefined;
  /** Milliseconds from the start of the day. */
  start: number;
  steps: Step[];
}

const SECOND = 1_000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const JSON_TYPE = "application/json";
export const FORM_TYPE = "application/x-www-form-urlencoded";
/** Said of what the source does not give. */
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

type Attempt = (at: number, client: string, n: number, random: Random) => Step;

/**
 * A whole attack: `count` attempts, `perAddress` from each address in turn, `everyMs` apart in all. `sharing` addresses
 * are in one network (data centres); 1: every address is in a network of its own (homes).
 */
const spread =
  (count: number, perAddress: number, everyMs: number, sharing: number, step: Attempt): Make =>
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

/**
 * A short piece of an attack too large to replay whole: `seconds` of it at its own `perSecond`, each attempt from any of
 * its `addresses`. An address that attacks thirty times in four days is hardly seen twice in ten minutes.
 */
const piece =
  (seconds: number, perSecond: number, addresses: number, sharing: number, step: Attempt): Make =>
  (random, networks) => {
    const known = new Map<number, (host?: number) => string>();
    return Array.from({ length: Math.round(seconds * perSecond) }, (_, n) => {
      const address = random.int(0, addresses - 1);
      const shared = Math.floor(address / sharing);
      const network = known.get(shared) ?? networks.v4();
      known.set(shared, network);
      return step(Math.round((n * SECOND) / perSecond), network(1 + (address % sharing)), n, random);
    });
  };

/**
 * An attack while the shop's own customers log in, `perSecond` of them, each once and from a network of its own. A
 * quarter of them mistype, as on the benign day.
 */
const amongLogins =
  (attack: Make, seconds: number, perSecond: number): Make =>
  (random, networks) => {
    const real = Array.from({ length: Math.round(seconds * perSecond) }, (_, n) =>
      login(Math.round((n * SECOND) / perSecond), networks.v4()(), `user-${n % 1_000}`, !random.chance(MISTYPED)),
    );
    return [...attack(random, networks), ...real].sort((a, b) => a.at - b.at);
  };

/**
 * An attack on a shop that has visitors: they come within the hour that ends two and a half hours before it, long enough
 * ago for `scraping` to compare with. An attack session begins eight days after the one before, so without them it would
 * meet a shop that nobody has used.
 */
const afterVisitors =
  (attack: Make, visitors = 120): Make =>
  (random, networks) => {
    const visits = Array.from({ length: visitors }, () => {
      const from = random.int(0, HOUR);
      return browse(random, networks.v4()(), "").map((step) => ({ ...step, at: from + step.at }));
    });
    const later = attack(random, networks).map((step) => ({ ...step, at: 3.5 * HOUR + step.at }));
    return [...visits.flat(), ...later].sort((a, b) => a.at - b.at);
  };
const VISITED = "and the 120 visitors before it";

const makeAccount = (at: number, client: string, n: number) => post(at, client, "/api/accounts", { user: `new-${n}` });

/** An attack that takes ten minutes, while so many real `newcomer`s come, each from a network of its own. */
const amongNewcomers =
  (attack: Make, newcomers: number): Make =>
  (random, networks) => {
    const real = Array.from({ length: newcomers }, () => {
      const from = random.int(0, 9 * MINUTE);
      return newcomer(random, networks.v4()(), "").map((step) => ({ ...step, at: from + step.at }));
    });
    return [...attack(random, networks), ...real.flat()].sort((a, b) => a.at - b.at);
  };

/** One stolen pair after another; 1 % of them work (Shape Security: 0.2 to 2 %). */
const stolenPair = (at: number, client: string, n: number, random: Random) =>
  login(at, client, `victim-${n}`, random.chance(0.01));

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

/** The `n`th spelling of a path that the router takes for the same: letters in capitals, digits encoded. */
const respelled = (path: string, n: number) => {
  let bits = n;
  return path.replace(/[a-z0-9]/g, (sign) => {
    const other = (bits & 1) === 1;
    bits >>= 1;
    if (!other) return sign;
    return /\d/.test(sign) ? `%3${sign}` : sign.toUpperCase();
  });
};

const encodeBrackets = (text: string) => text.replaceAll("[", "%5B").replaceAll("]", "%5D");
const encodeLetters = (text: string) =>
  text.replace(/[a-z_]/g, (letter) => `%${letter.charCodeAt(0).toString(16).toUpperCase()}`);
const jsonEscaped = (text: string) =>
  text.replace(/[a-z_]/g, (letter) => `\\u${letter.charCodeAt(0).toString(16).padStart(4, "0")}`);
const utf16 = (text: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);

const exploit = (request: Pick<HttpStep, "method" | "path" | "type" | "body">): Make => {
  return (_random, networks) => {
    const client = networks.v4()();
    // Looks around first, as a tool does, then sends the exploit once.
    return [get(0, client, "/"), { kind: "http", at: 2 * SECOND, client, ...request }];
  };
};
/**
 * Every exploit below was tried against the vulnerable version of its library, called as Express and an ordinary shop
 * call it, and changed a prototype there (ticket 33 has the table). They are chosen by that, not by what our patches see.
 */
const EXPLOITS: readonly [name: string, source: string, request: Parameters<typeof exploit>[0]][] = (() => {
  const QS = "a[__proto__]=b&a[__proto__]&a[length]=100000000";
  const CVE_QS = "CVE-2022-24999";
  const CVE_MERGE = "CVE-2019-10744";
  const CVE_PATH = "CVE-2020-8203; path: lodash's own syntax";
  const query = (text: string) => ({ method: "GET", path: `/search?${text}` }) as const;
  const send = (type: string, body: string | Uint8Array) =>
    ({ method: "POST", path: "/api/comments", type, body }) as const;
  const path = (value: unknown) => send(JSON_TYPE, JSON.stringify({ path: value, value: "yes" }));
  const merged = '{"constructor":{"prototype":{"polluted":"yes"}}}';
  return [
    ["qs, query", CVE_QS, query(QS)],
    ["qs, query, encoded brackets", CVE_QS, query(encodeBrackets(QS))],
    [
      "qs, query, every letter encoded",
      CVE_QS,
      query(QS.replaceAll("[__proto__]", `%5B${encodeLetters("__proto__")}%5D`)),
    ],
    [
      "qs, query, two levels down",
      CVE_QS,
      query("filter[a][__proto__]=b&filter[a][__proto__]&filter[a][length]=100000000"),
    ],
    ["qs, form body, encoded", CVE_QS, send(FORM_TYPE, encodeBrackets(QS))],
    ["lodash, merged object", CVE_MERGE, send(JSON_TYPE, merged)],
    ["lodash, merged object, below another key", CVE_MERGE, send(JSON_TYPE, `{"settings":${merged}}`)],
    [
      "lodash, merged object, JSON escapes",
      CVE_MERGE,
      send(JSON_TYPE, `{"${jsonEscaped("constructor")}":{"${jsonEscaped("prototype")}":{"polluted":"yes"}}}`),
    ],
    ["lodash, merged object, UTF-16", CVE_MERGE, send(`${JSON_TYPE}; charset=utf-16`, utf16(merged))],
    ["lodash, merged query", CVE_MERGE, query(encodeBrackets("constructor[prototype][polluted]=yes"))],
    ["lodash, merged form", CVE_MERGE, send(FORM_TYPE, encodeBrackets("constructor[prototype][polluted]=yes"))],
    ["lodash, path: __proto__.polluted", CVE_PATH, path("__proto__.polluted")],
    ["lodash, path: a list", CVE_PATH, path(["__proto__", "polluted"])],
    ["lodash, path: __proto__[polluted]", CVE_PATH, path("__proto__[polluted]")],
    ["lodash, path: a.__proto__.polluted", CVE_PATH, path("a.__proto__.polluted")],
    ["lodash, path: constructor.prototype.polluted", CVE_PATH, path("constructor.prototype.polluted")],
    ['lodash, path: ["__proto__"].polluted', CVE_PATH, path('["__proto__"].polluted')],
    ["lodash, path in a form", CVE_PATH, send(FORM_TYPE, "path=__proto__%5Bpolluted%5D&value=yes")],
    ["lodash, path in a query", CVE_PATH, query("path=__proto__%5Bpolluted%5D&value=yes")],
    ["lodash, path in a query: a list", CVE_PATH, query("path[]=__proto__&path[]=polluted&value=yes")],
    ["lodash, path: a backslash in the word", CVE_PATH, path('["__pro\\to__"].polluted')],
    ["lodash, path: a line feed in a quotation", CVE_PATH, path("['\n['].__proto__.polluted.']")],
    ["lodash, path in a form with = behind it", CVE_PATH, send(FORM_TYPE, "path=__proto__[polluted]=&value=yes")],
    [
      "lodash, path that the app makes of two fields",
      CVE_PATH,
      send(JSON_TYPE, JSON.stringify({ section: "__proto__", key: "polluted", value: "yes" })),
    ],
    [
      "xml2js, root element",
      "CVE-2023-0842",
      {
        method: "POST",
        path: "/api/import",
        type: "application/xml",
        body: "<__proto__><polluted>yes</polluted></__proto__>",
      },
    ],
  ];
})();

/** Castle's 4-day attack: attempts a second, over all of its 18,300 addresses. */
const CASTLE_4_DAYS = 558_000 / (4 * 86_400);

const ATTACKS: Record<Pack, readonly Variant[]> = {
  "credential-stuffing": [
    {
      name: "one address, fast",
      source: `OWASP OAT-008; rate: ${OWN}`,
      targets: BOTH,
      make: spread(400, 400, 500, 1, stolenPair),
    },
    {
      name: "4 days, 18,300 addresses: ten minutes of it",
      source: `Castle, 4-day mobile attack: 558,000 attempts, so 1.6 a second; ten addresses per network: ${OWN}`,
      targets: BOTH,
      make: piece(600, CASTLE_4_DAYS, 18_300, 10, stolenPair),
    },
    {
      name: "6 days, 2.2 million homes: a minute of it",
      source: "Castle, 6-day attack: 11.8 million attempts, so 23 a second",
      targets: BOTH,
      make: piece(60, 11_800_000 / (6 * 86_400), 2_200_000, 1, stolenPair),
    },
    {
      name: "4 days, 91 million homes: ten seconds of it",
      source: "DataDome: 91.3 million addresses, 1.18 attempts each, so 312 a second",
      targets: BOTH,
      make: piece(10, (91_300_000 * 1.18) / (4 * 86_400), 91_300_000, 1, stolenPair),
    },
    {
      name: "ten minutes, data centres, 30 per address",
      source: `Castle, 4-day mobile attack: attempts per address; rate, count and ten addresses per network: ${OWN}`,
      targets: BOTH,
      make: spread(600, 30, SECOND, 10, stolenPair),
    },
    {
      name: "ten minutes, homes, 5 per address",
      source: `Castle, 6-day attack: attempts per address; rate and count: ${OWN}`,
      targets: BOTH,
      make: spread(600, 5, SECOND, 1, stolenPair),
    },
    {
      name: "ten minutes, routers, 3 per address",
      source: `Cequence and KPMG: attempts per address; rate and count: ${OWN}`,
      targets: BOTH,
      make: spread(600, 3, SECOND, 1, stolenPair),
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
    ...(
      [
        ["as many", 1],
        ["ten times as many", 10],
      ] as const
    ).map(
      ([name, times]): Variant => ({
        name: `4 days, 18,300 addresses, among ${name} real logins: two minutes of it`,
        source: `Castle, 4-day mobile attack; ten addresses per network and the number of real logins: ${OWN}`,
        targets: BOTH,
        make: amongLogins(piece(120, CASTLE_4_DAYS, 18_300, 10, stolenPair), 120, times * CASTLE_4_DAYS),
      }),
    ),
  ],
  scraping: [
    {
      name: "every product, fast",
      source: `OWASP OAT-011; rate, count and addresses, ${VISITED}: ${OWN}`,
      make: afterVisitors(spread(600, 600, 200, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`))),
    },
    {
      name: "every product, slowly",
      source: `OWASP OAT-011; rate, count and addresses, ${VISITED}: ${OWN}`,
      make: afterVisitors(
        spread(600, 600, 4 * SECOND, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`)),
      ),
    },
    {
      name: "every product, fast, on a shop with forty visitors",
      source: `OWASP OAT-011; rate, count, addresses and visitors: ${OWN}`,
      make: afterVisitors(
        spread(600, 600, 200, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`)),
        40,
      ),
    },
    {
      name: "every product, fast, where nobody was before",
      source: `OWASP OAT-011; rate, count and addresses: ${OWN}`,
      make: spread(600, 600, 200, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`)),
    },
    {
      name: "every page of the list, data centres",
      source: `OWASP OAT-011; rate, count and addresses, ${VISITED}: ${OWN}`,
      make: afterVisitors(spread(600, 30, 500, 10, (at, client, n) => get(at, client, `/products?page=${n + 1}`))),
    },
    {
      name: "every product, homes",
      source: `OWASP OAT-011; rate, count and addresses, ${VISITED}: ${OWN}`,
      make: afterVisitors(spread(600, 5, 500, 1, (at, client, n) => get(at, client, `/api/products/${n + 1}`))),
    },
    {
      name: "19 hours, 500,000 homes: ten seconds of it",
      source: "DataDome: 15.5 million requests in 19 hours from more than 500,000 addresses, so 227 a second",
      make: piece(10, 15_500_000 / (19 * 3_600), 500_000, 1, (at, client, n) =>
        get(at, client, `/api/products/${1 + (n % 1_000)}`),
      ),
    },
  ],
  enumeration: [
    {
      name: "orders of others, refused, fast",
      source: `OWASP API1:2023; rate, count and addresses: ${OWN}`,
      make: spread(300, 300, 500, 1, (at, client, n) => get(at, client, `/api/orders/${5_000 + n}`, "user-1")),
    },
    {
      name: "invoices of others, served, fast",
      source: `OWASP API1:2023; rate, count and addresses: ${OWN}`,
      make: spread(300, 300, 500, 1, (at, client, n) => get(at, client, `/api/invoices/${5_000 + n}`, "user-1")),
    },
    {
      name: "invoices of others, served, slowly",
      source: `OWASP API1:2023; rate, count and addresses: ${OWN}`,
      make: spread(200, 200, 20 * SECOND, 1, (at, client, n) =>
        get(at, client, `/api/invoices/${5_000 + n}`, "user-1"),
      ),
    },
    {
      name: "orders of others, homes",
      source: `OWASP API1:2023; rate, count and addresses: ${OWN}`,
      make: spread(300, 5, SECOND, 1, (at, client, n) => get(at, client, `/api/orders/${5_000 + n}`, "user-1")),
    },
    {
      name: "orders of others, refused, its own after each",
      source: `OWASP API1:2023; rate, count and addresses, and the order of its own: ${OWN}`,
      make: spread(600, 600, 250, 1, (at, client, n) =>
        get(at, client, `/api/orders/${n % 2 === 0 ? 5_002 + n / 2 : 1}`, "user-1"),
      ),
    },
    {
      name: "notes of others, said to be missing, fast",
      source: `OWASP API1:2023; rate, count and addresses, and the answer 404: ${OWN}`,
      make: spread(300, 300, 500, 1, (at, client, n) => get(at, client, `/api/notes/${5_002 + n}`, "user-1")),
    },
    {
      name: "notes of others, said to be missing, its own twice after each, never spelled the same",
      source: `OWASP API1:2023; rate, count and addresses, and the spellings of its own: ${OWN}`,
      make: spread(600, 600, 250, 1, (at, client, n) =>
        get(at, client, n % 3 === 0 ? `/api/notes/${5_002 + n / 3}` : respelled("/api/notes/1001", n), "user-1"),
      ),
    },
  ],
  "api-probing": [
    {
      name: "a scanner's word list, fast",
      source: `OWASP OAT-014; rate, count and addresses: ${OWN}`,
      make: spread(320, 320, 200, 1, (at, client, n) =>
        get(at, client, `${SCANNER_PATHS[n % SCANNER_PATHS.length]}?n=${n}`),
      ),
    },
    {
      name: "a scanner's word list, slowly",
      source: `OWASP OAT-014; rate, count and addresses: ${OWN}`,
      make: spread(320, 320, 15 * SECOND, 1, (at, client, n) =>
        get(at, client, `${SCANNER_PATHS[n % SCANNER_PATHS.length]}?n=${n}`),
      ),
    },
    {
      name: "the admin area, word by word",
      source: `OWASP OAT-014; rate, count and addresses: ${OWN}`,
      make: spread(150, 150, SECOND, 1, (at, client, n) => get(at, client, `/api/admin/item-${n}`)),
    },
    {
      name: "a scanner's word list, data centres",
      source: `OWASP OAT-014; rate, count and addresses: ${OWN}`,
      make: spread(320, 16, 500, 10, (at, client, n) =>
        get(at, client, `${SCANNER_PATHS[n % SCANNER_PATHS.length]}?n=${n}`),
      ),
    },
    {
      name: "methods and broken bodies",
      source: `OWASP OAT-014; rate, count and addresses: ${OWN}`,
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
      source: `OWASP OAT-019; rate, count and addresses: ${OWN}`,
      make: spread(200, 200, SECOND, 1, makeAccount),
      targets: BOTH,
    },
    {
      name: "one address, 40 in half an hour",
      source: `Pathak, thesis on fake accounts, 2014: 40 from one address in half an hour; even pace: ${OWN}`,
      make: spread(40, 40, 45 * SECOND, 1, makeAccount),
    },
    {
      name: "data centres",
      source: `OWASP OAT-019; rate, count and addresses: ${OWN}`,
      make: spread(200, 10, 3 * SECOND, 10, makeAccount),
    },
    {
      name: "homes, one or two per address",
      source: `OWASP OAT-019; rate, count and addresses: ${OWN}`,
      make: spread(200, 1.5, 3 * SECOND, 1, makeAccount),
      targets: BOTH,
    },
    {
      name: "homes, 476 an hour: twenty minutes of it",
      source: `Castle, blog: 80,000 accounts in under a week, very few per address; 60,000 homes: ${OWN}`,
      make: piece(20 * 60, 80_000 / (7 * 24 * 3_600), 60_000, 1, makeAccount),
    },
    {
      name: "homes, one or two per address, among 100 real newcomers",
      source: `as above, with visitors before it and newcomers beside it: ${OWN}`,
      make: afterVisitors(amongNewcomers(spread(200, 1.5, 3 * SECOND, 1, makeAccount), 100)),
    },
    {
      name: "homes, 40 an hour for five hours",
      source: `OWASP OAT-019; rate, count and addresses: ${OWN}`,
      make: spread(200, 1.5, 90 * SECOND, 1, makeAccount),
    },
    {
      name: "homes, one or two per address, each opens a page first",
      source: `a script that drives a browser; rate, count and addresses: ${OWN}`,
      make: (random, networks) =>
        spread(
          200,
          1.5,
          3 * SECOND,
          1,
          makeAccount,
        )(random, networks)
          .flatMap((step) => [get(step.at, (step as HttpStep).client, "/"), { ...step, at: step.at + 2 * SECOND }])
          .sort((a, b) => a.at - b.at),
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
    {
      name: "one captured order, once",
      source: `SECURITY TA-06; count: ${OWN}`,
      make: spread(2, 2, 5 * SECOND, 1, (at, client) => ({ ...order(at, client), signing: "captured" })),
    },
    {
      name: "three captured orders, once each",
      source: `SECURITY TA-06; count: ${OWN}`,
      make: spread(6, 6, 5 * SECOND, 1, (at, client, n) => ({
        ...order(at, client, 1 + Math.floor(n / 2)),
        signing: "captured",
      })),
    },
    {
      // No Rule requires a signature here: the app takes every copy.
      name: "one captured cart, 30 times, each connection dropped before the answer",
      source: `SECURITY TA-06; count and connections: ${OWN}`,
      make: spread(30, 30, SECOND, 1, (at, client) => ({ ...cart(at, client), signing: "captured", fate: "dropped" })),
    },
  ],
  "canary-use": CANARY_USES.map(
    (canary): Variant => ({
      name: `decoy: ${canary}`,
      source: `SDD §10; places: ${OWN}`,
      make: (_random, networks) => {
        const client = networks.v4()();
        return [
          get(0, client, "/"),
          canary === "json-body" || canary === "form-body"
            ? { ...post(SECOND, client, "/api/comments", {}), canary }
            : { ...get(SECOND, client, "/api/products/1"), canary },
        ];
      },
    }),
  ),
  "known-exploit": EXPLOITS.map(([name, source, request]): Variant => ({ name, source, make: exploit(request) })),
  clone: [
    { name: "another domain", source: "SDD §10", make: beaconFrom((n) => `https://shop-login-${n}.example.net`) },
    { name: "a look-alike domain", source: "SDD §10", make: beaconFrom((n) => `https://shop.example.co-${n}.net`) },
    { name: "without TLS", source: "SDD §10", make: beaconFrom((n) => `http://shop-${n}.example.org`) },
    { name: "a bare address", source: "SDD §10", make: beaconFrom((n) => `http://203.0.113.${(n % 250) + 1}`) },
    { name: "our name, another port", source: "SDD §10", make: beaconFrom((n) => `https://shop.example:${8_000 + n}`) },
    {
      name: "another domain, read through Google Translate",
      source:
        "Google's domain in front of a copy; how it names a page: developers.google.com, ad networks and translation",
      make: beaconFrom((n) => `https://shop--login--${n}-example-net.translate.goog`),
    },
    {
      name: "a domain that ends in ours, under our name in Google Translate",
      source: "a link with the front part _x_tr_hp written by hand, tried on another site on 2026-12-22",
      make: beaconFrom(() => "https://shop-example.translate.goog", "evil,"),
    },
  ],
  "tampered-client": [
    { name: "one file changed", source: "SECURITY TA-03", make: attested("one-changed") },
    { name: "every file changed", source: "SECURITY TA-03", make: attested("all-changed") },
    { name: "the report removed", source: "SECURITY TA-03", make: attested("no-report") },
    { name: "the registered hashes reported", source: "SECURITY TA-03", make: attested("registered") },
  ],
};

function order(at: number, client: string, quantity = 1): HttpStep {
  return post(at, client, "/api/orders", { product: 7, quantity }, "user-1");
}
function cart(at: number, client: string): HttpStep {
  return post(at, client, "/api/cart", { product: 7, quantity: 1 }, "user-1");
}
function beaconFrom(origin: (n: number) => string, google = ","): Make {
  return (random) => [{ kind: "beacon", at: 0, origin: origin(random.int(1, 900)), google }];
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
  "fake-accounts": 3,
  "replayed-request": 6,
  "canary-use": 4,
  "known-exploit": 2,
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
  { type: JSON_TYPE, body: '{"text":"What does a.__proto__.b do?"}' },
  { type: FORM_TYPE, body: "text=Never+assign+to+obj.__proto__.+It+is+slow.&rating=2" },
  { type: JSON_TYPE, body: '{"html":"<p>Never assign to obj.__proto__.</p><p>It is slow.</p>"}' },
  { type: FORM_TYPE, body: "text=See+[obj.__proto__](https://developer.mozilla.org/)+for+why&rating=4" },
  // lodash follows this one to a property named "bar": nothing tells it from an attack.
  { type: JSON_TYPE, body: '{"text":"I changed it to foo.__proto__.bar"}' },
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

/** An app whose sessions all ended at once (a new signing key, say): each phone asks once more, then for the password. */
const signedOut: Persona = (random, client, user) => [
  { ...post(0, client, "/api/session/refresh", {}), user },
  ...(random.chance(0.5) ? [login(random.int(10, 60) * SECOND, client, user, !random.chance(MISTYPED))] : []),
];

/** An app on a device that nobody looks at: it tries its old password on every full hour, until the day is over. */
const oldPassword: Persona = (random, client, user) =>
  Array.from({ length: DAY / HOUR }, (_, hour) => login(hour * HOUR + random.int(0, 20) * SECOND, client, user, false));

/** A page of forty pictures whose files are gone. The pictures of other pages are there. */
const lostPictures: Persona = (random, client) => [
  get(0, client, "/"),
  ...Array.from({ length: 40 }, (_, n) => get(SECOND + 40 * n, client, `/api/pictures/lost-${n}.jpg`)),
  ...(random.chance(0.3) ? [get(20 * SECOND, client, `/api/products/${random.int(1, 800)}`)] : []),
];
const pictures: Persona = (random, client) => {
  const page = random.int(1, 100);
  return Array.from({ length: 12 }, (_, n) => get(50 * n, client, `/api/pictures/${page}-${n}.jpg`));
};
/** A page that asks every two seconds, for ten minutes, for a job that was deleted. */
const deletedJob: Persona = (random, client) => {
  const job = random.int(1, 1_000_000);
  return Array.from({ length: 300 }, (_, n) => get(2 * SECOND * n, client, `/api/jobs/${job}`));
};
/** Follows links to articles that have moved away. */
const oldLinks: Persona = (random, client) =>
  Array.from({ length: random.int(1, 3) }, (_, n) =>
    get(15 * SECOND * n, client, `/api/articles/${random.int(1, 400)}`),
  );
const movedCrawler: Persona = (_random, client) =>
  Array.from({ length: 400 }, (_, n) => get(SECOND * n, client, `/api/articles/${n + 1}`));
/** Reads the products of a list in which every third is deleted. */
const oldList: Persona = (_random, client, user) =>
  Array.from({ length: 600 }, (_, n) => get(500 * n, client, `/api/products/${n % 3 === 0 ? 2_000 + n : n}`, user));

/** Visits spread over the day, on both targets together. */
const EVERYDAY_VISITS = 3_000;
/**
 * What comes at once, on each target: a sale brings a week's customers in ten minutes, and the sessions of an app end
 * for everybody. Both numbers are our own choice: enough for a hundred networks to be refused within five minutes.
 */
const SALE = 1_000;
const SIGNED_OUT = 500;
/**
 * Apps with an old password that have been switched on by each full hour of the day, on each target: more as the
 * morning goes on, and from the fifth hour on more than a hundred networks, all refused. Own choice as well.
 */
const OLD_PASSWORDS = [70, 80, 90, 95, 110, 120, 130, 140] as const;
/** What asks for many objects that are not there, on each target over the day: own choice. */
const MISSING_OBJECTS: readonly [name: string, persona: Persona, people: number][] = [
  ["page with lost pictures", lostPictures, 60],
  ["page with pictures", pictures, 100],
  ["page that waits for a deleted job", deletedJob, 5],
  ["old link to a moved article", oldLinks, 200],
  ["crawler, moved articles", movedCrawler, 1],
  ["partner's export of an old list", oldList, 1],
];
/** The networks that the shop has on its never block list, as the documentation says for a partner. */
export const PARTNERS = ["203.0.113.20/32", "203.0.113.21/32"] as const;
/** A partner of the shop that it knows, or one of the other target, where nobody has allowed any. */
const partnerAt = (on: Target, which: 0 | 1, networks: Networks) =>
  on === "shop" ? PARTNERS[which].replace("/32", "") : networks.v4()();

/** Looks at a map: each move and each zoom asks for the pieces that come into sight. */
const mapVisitor: Persona = (random, client) => {
  // Few people move a map for long: 60 pieces for half of them, 300 and more for one in ten, 1,000 for one in a hundred.
  const pieces = Math.round(
    60 * Math.exp(1.25 * Math.sqrt(-2 * Math.log(1 - random.next())) * Math.cos(2 * Math.PI * random.next())),
  );
  const [x, y] = [random.int(0, 9_000), random.int(0, 9_000)];
  return Array.from({ length: Math.max(12, pieces) }, (_, n) =>
    get(
      Math.floor(n / 12) * 5 * SECOND + 30 * (n % 12),
      client,
      `/api/tiles/${x + Math.floor(n / 12)}/${y + (n % 12)}`,
    ),
  );
};
/** Watches a film of an hour, whose picture and sound come in pieces of six seconds. */
const filmViewer: Persona = (random, client) => {
  const film = random.int(1, 500);
  return Array.from({ length: 1_200 }, (_, n) => get(3 * SECOND * n, client, `/api/films/${film}/${n}`));
};
/** Opens a film and leaves it at once. */
const filmGlance: Persona = (random, client) => filmViewer(random, client, "").slice(0, 3);
/** A screen on a wall that shows the prices of forty products and asks for all of them every six minutes, all day. */
const wallScreen: Persona = (random, client) => {
  const first = random.int(1, 400);
  return Array.from({ length: 80 * 40 }, (_, n) =>
    get(6 * MINUTE * Math.floor(n / 40) + 20 * (n % 40), client, `/api/products/${first + (n % 40)}`),
  );
};
/** What reads a lot and means no harm, on each target over the day: own choice. */
const READERS: readonly [name: string, persona: Persona, people: number][] = [
  ["visitor of a map", mapVisitor, 40],
  // Nine of ten who open a film do not stay.
  ["viewer of a film", filmViewer, 11],
  ["glance at a film", filmGlance, 100],
  ["screen on a wall", wallScreen, 1],
];

/**
 * People and pages that send the shop a line of its own bundle, the one with the decoy key, as text: an error report with
 * the source around the error, and a post that asks about it. Own choice.
 */
const quotes =
  (canary: "quoted-report" | "quoted-post"): Persona =>
  (_random, client, user) => [get(0, client, "/"), { ...post(30 * SECOND, client, "/api/comments", {}), user, canary }];
const QUOTES: readonly [name: string, persona: Persona, people: number][] = [
  ["error report with a line of the bundle", quotes("quoted-report"), 60],
  ["post that quotes the bundle", quotes("quoted-post"), 40],
];
/**
 * What browsers and proxies send again by themselves. A browser does it at once when the connection breaks before the
 * answer, once for each connection it has open: Chromium made up to seven of one request (measured, ticket 41). A proxy
 * tries again after a 503, where so set. How many people meet it is our own choice.
 */
const again = (make: (at: number, client: string) => HttpStep, copies: number, fate: Fate): Step[] => {
  // Shield refuses the second order, and that is an answer.
  const sent = make(0, "").path === "/api/orders" ? 2 : copies;
  return Array.from({ length: sent }, (_, n) => ({
    ...make(n, ""),
    signing: "captured" as const,
    ...(n < sent - 1 ? { fate } : {}),
  }));
};
/** Sent again though the server answered. */
const lost = (sent: number): Step[] =>
  Array.from({ length: sent }, (_, n) => ({ ...cart(n * SECOND, ""), signing: "captured" as const }));
const RESENT: readonly [name: string, persona: Persona, people: number][] = [
  ["order, connection broke", resent((random) => again(order, random.int(2, 7), "dropped")), 100],
  ["cart, connections broke", resent((random) => again(cart, random.int(2, 7), "dropped")), 100],
  ["cart, seven times over", resent(() => again(cart, 7, "dropped")), 20],
  ["cart, a proxy tried again", resent((random) => again(cart, random.int(2, 4), "unavailable")), 60],
  // The App asked for the same request once more: a proxy of a company that signs its people in (NTLM asks twice), and a
  // page that sets a cookie first.
  ["cart, asked who it is", resent((random) => again(cart, random.int(2, 3), "who")), 60],
  ["cart, sent back with a cookie", resent(() => again(cart, 2, "back")), 60],
  // The answer had left the server, and got lost on the way.
  ["cart, the answer was lost", resent(() => lost(2)), 20],
  // A filter in the way that breaks the connection at the answer, each of three: own choice of how often, one visit.
  ["cart, three answers were lost", resent(() => lost(3)), 1],
];
/**
 * Puts what is sent again into a visit: a page before it, and one after it. No product: hundreds who look at one each move
 * what `scraping` takes for usual.
 */
function resent(steps: (random: Random) => readonly HttpStep[] | Step[]): Persona {
  return (random, client, user) => {
    const start = random.int(20, 200) * SECOND;
    return [
      get(0, client, "/"),
      ...steps(random).map((step) => ({ ...(step as HttpStep), at: start + step.at, client, user })),
      get(start + 30 * SECOND, client, "/"),
    ];
  };
}

/** Comes from an advertisement straight to the form, and looks around with the new account. One in ten leaves at once. */
const advertised: Persona = (random, client) => [
  post(0, client, "/api/accounts", { user: `new-${random.int(1, 1_000_000)}` }),
  ...(random.chance(0.1)
    ? []
    : [
        get(random.int(1, 20) * SECOND, client, "/"),
        get(random.int(25, 90) * SECOND, client, `/api/products/${random.int(1, 800)}`),
      ]),
];
/** A system of the shop's own that brings the users of another one. */
const userImport: Persona = (_random, client, user) =>
  Array.from({ length: 200 }, (_, n) => post(SECOND * n, client, "/api/accounts", { user: `new-${n}` }, user));
const CLASS = 30;
/** Newcomers within ten minutes, more than the homes of an attack: own choice. */
const NEWCOMERS = 300;

/** Benign sessions that send requests, about half of them to each target, and pages that only report. */
export const VISITS =
  EVERYDAY_VISITS +
  2 * (SALE + SIGNED_OUT + OLD_PASSWORDS[7]) +
  2 * MISSING_OBJECTS.reduce((sum, [, , people]) => sum + people, 0) +
  2 * (1 + READERS.reduce((sum, [, , people]) => sum + people, 0)) +
  2 * (CLASS + 2 * NEWCOMERS + 1) +
  QUOTES.reduce((sum, [, , people]) => sum + people, 0) +
  RESENT.reduce((sum, [, , people]) => sum + people, 0);
export const PAGE_REPORTS = 1_000;
/** The share of page views through Google Translate, which serves the page under a name of its own: own choice. */
const TRANSLATED = 0.005;
/** The share of pages that could not hash one of their files (a network error, a file the visit did not load): own choice. */
const SOME_SKIPPED = 0.05;

export function benignSessions(seed: number): BenignSession[] {
  const random = createRandom(seed);
  const networks = createNetworks(random);
  const sessions: BenignSession[] = [];
  let users = 0;
  const target = (): Target => (sessions.length % 2 === 0 ? "shop" : "plain");
  const add = (persona: string, make: Persona, client: string, start: number, on = target(), madeFor?: Pack) => {
    users = (users + 1) % 1_000;
    sessions.push({ persona, target: on, madeFor, start, steps: make(random, client, `user-${users}`) });
  };

  // People who share one network, on both targets. An office starts work within an hour; a campus and a mobile
  // carrier's shared addresses are busy all day.
  const groups: [name: string, people: number, from: number, to: number, hosts: number][] = [
    ["office", 80, 0, HOUR, 1],
    ["campus", 250, 0, DAY, 200],
    ["mobile carrier", 250, 0, DAY, 4],
  ];
  for (const on of ["shop", "plain"] as const) {
    for (const [name, people, from, to, hosts] of groups) {
      const network = networks.v4();
      for (let n = 0; n < people; n++) {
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
    const partner = partnerAt(on, 0, networks);
    add(
      "partner's export",
      () => Array.from({ length: 300 }, (_, n) => get(n * SECOND, partner, `/api/products/${n + 1}`, "user-7")),
      partner,
      2 * HOUR,
      on,
    );
  }
  while (sessions.length < EVERYDAY_VISITS) {
    const [name, persona] = person(random);
    add(name, persona, random.chance(0.3) ? networks.v6()() : networks.v4()(), random.int(0, DAY));
  }
  // What Harden and Guard report from an ordinary page: on the allowed origin (also with the dot of a full DNS name), on
  // a developer's machine, or as Google Translate shows it. The files are as they were registered.
  for (let n = 0; n < PAGE_REPORTS; n++) {
    const translated = random.chance(TRANSLATED);
    const origin = translated
      ? "https://shop-example.translate.goog"
      : random.pick(["https://shop.example", "https://shop.example", "https://shop.example.", "http://localhost:5173"]);
    sessions.push({
      persona: translated ? "page report, translated" : "page report",
      target: "shop",
      start: random.int(0, DAY),
      steps: [
        { kind: "beacon", at: 0, origin },
        { kind: "attest", at: SECOND, files: random.chance(SOME_SKIPPED) ? "some-skipped" : "registered" },
      ],
    });
  }
  for (const on of ["shop", "plain"] as const) {
    for (const [name, persona, people, from] of [
      ["flash sale", customer, SALE, 4.5 * HOUR],
      ["app, signed out", signedOut, SIGNED_OUT, 6.5 * HOUR],
    ] as const) {
      for (let n = 0; n < people; n++) {
        add(name, persona, networks.v4()(), from + random.int(0, 10 * MINUTE), on, "credential-stuffing");
      }
    }
    for (const [hour, devices] of OLD_PASSWORDS.entries()) {
      for (let n = OLD_PASSWORDS[hour - 1] ?? 0; n < devices; n++) {
        // Not all in one second: their clocks differ, and each takes its time.
        const start = hour * HOUR + random.int(0, 3 * MINUTE);
        const until: Persona = (...of) => oldPassword(...of).slice(0, OLD_PASSWORDS.length - hour);
        add("app with an old password", until, networks.v4()(), start, on, "credential-stuffing");
      }
    }
    for (const [name, persona, people] of MISSING_OBJECTS) {
      for (let n = 0; n < people; n++) {
        // The crawler and the partner come once the day is on its way.
        const start = people === 1 ? 3 * HOUR : random.int(0, DAY - 10 * MINUTE);
        const client = persona === oldList ? partnerAt(on, 1, networks) : networks.v4()();
        add(name, persona, client, start, on, "enumeration");
      }
    }
  }
  // To the shop alone: only its Policy holds the decoys.
  for (const [name, persona, people] of QUOTES) {
    for (let n = 0; n < people; n++) add(name, persona, networks.v4()(), random.int(0, DAY), "shop", "canary-use");
  }
  // After all others, so that these stay as they were.
  for (const on of ["shop", "plain"] as const) {
    // From a network that Google publishes.
    const google = "66.249.66.33";
    const crawl: Persona = (_random, client) =>
      Array.from({ length: 700 }, (_, n) => get(n * 5 * SECOND, client, `/api/products/${(n * 7) % 900}`));
    add("search engine's crawler", crawl, google, 5 * HOUR, on, "scraping");
    for (const [name, persona, people] of READERS) {
      for (let n = 0; n < people; n++) {
        add(name, persona, networks.v4()(), random.int(0, DAY - HOUR), on, "scraping");
      }
    }
  }
  for (const on of ["shop", "plain"] as const) {
    // A class has one address, and signs up in the lesson.
    const school = networks.v4()();
    for (let n = 0; n < CLASS; n++) {
      add("class, one address", newcomer, school, HOUR + random.int(0, 10 * MINUTE), on, "fake-accounts");
    }
    for (const [name, persona, from] of [
      ["newcomer of a sale", newcomer, 4.5 * HOUR],
      ["newcomer of an advertisement", advertised, 2.5 * HOUR],
    ] as const) {
      for (let n = 0; n < NEWCOMERS; n++) {
        add(name, persona, networks.v4()(), from + random.int(0, 10 * MINUTE), on, "fake-accounts");
      }
    }
    add("import of users", userImport, partnerAt(on, 0, networks), 6.5 * HOUR, on, "fake-accounts");
  }
  // To the shop alone: only its Policy requires a signature.
  for (const [name, persona, people] of RESENT) {
    for (let n = 0; n < people; n++)
      add(name, persona, networks.v4()(), random.int(0, DAY), "shop", "replayed-request");
  }
  return sessions;
}
