// Slice 43: an API with one of everything in it, for the requests of `api.test.ts` to meet. No request leaves the
// process: names resolve to one public address, and alerts and ownership checks are answered here.
import { generateKeyPairSync } from "node:crypto";
import {
  confirmationPhrase,
  EXAMPLE_ADVISORY,
  EXAMPLE_BUILD_MANIFEST,
  EXAMPLE_CANARIES,
  EXAMPLE_INVENTORY,
  EXAMPLE_LIMIT_RULE,
  EXAMPLE_LOGIC,
  EXAMPLE_POLICY_RULE,
  EXAMPLE_ROUTE_INVENTORY,
  EXAMPLE_RULES_OF_ENGAGEMENT,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { jwkThumbprint, logicDigest, routesDigest } from "@antireverse/protocol/server";
import { markSteppedUp } from "../../../apps/api/src/auth/sessions.ts";
import { createDetector } from "../../../apps/api/src/detect/detector.ts";
import { createNotifier } from "../../../apps/api/src/notify/notifier.ts";
import { createSloService } from "../../../apps/api/src/slo/service.ts";
import { fixtureSource } from "../../../apps/api/src/vulns/source.ts";
import { syncAdvisories } from "../../../apps/api/src/vulns/sync.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  json,
  makeTestApi,
  shieldEvent,
  type TestApi,
  withReason,
} from "../../../apps/api/test/helpers.ts";

const VITALS_TOKEN = `arv_${"v".repeat(43)}`;
const OPS_TOKEN = `aro_ops_${"o".repeat(43)}`;
/** These end the very session or data that the other requests need; the last one does not end. */
const LEFT_OUT = [/sign-out/, /session\/rotate/, /organization\/deletion/, /stream$/];
/** Answers that stand at the door: they say nothing about the route behind it. */
const AT_THE_DOOR = ["unauthorized", "forbidden", "organization-required", "step-up-required", "owner-required"];
/** What an id in a path is the id of. `:id` is told by the word in front of it. */
const PREFIXES: Record<string, string> = {
  appId: "app",
  channelId: "chn",
  entryId: "alw",
  userId: "usr",
  targetId: "tgt",
  buildId: "bld",
  findingId: "fnd",
  incidentId: "inc",
  containmentId: "cnt",
  recipientId: "rcp",
  deletionId: "del",
  keys: "key",
  sessions: "ses",
  passkeys: "pk",
  invitations: "inv",
  organizations: "org",
  campaigns: "cmp",
  assessments: "asm",
};
const { kty, crv, x, y } = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
const jwk = { kty, crv, x, y } as Parameters<typeof jwkThumbprint>[0];
const HEX = "0123456789abcdef01234567";
const B64 = "A".repeat(43);

export interface Route {
  method: string;
  path: string;
}
export interface Service {
  api: TestApi;
  /** Every route that a request of ours may meet. */
  routes: Route[];
  /** Who asks: nobody, or one of the credentials that the API gives out. */
  credentials: Record<string, string>[];
  /** Which of `credentials` get past the door of a route. */
  welcome(route: Route): number[];
  /** A body that the route takes, where it takes one. */
  bodyOf(route: Route): unknown;
  /** The path with the ids of things that are there. `others` replaces an id, one for each place in the path. */
  pathOf(route: Route, others?: readonly (string | null)[]): string;
  /** Sends one, a second after the last, from an address that has not asked before. Ids in the answer are kept. */
  send(target: string, init: RequestInit): Promise<{ status: number; type: string | null; text: string }>;
}

export async function startService(): Promise<Service> {
  let clock = Date.parse("2026-12-23T06:00:00.000Z");
  let caller = 0;
  let code = "";
  let record = "";
  const now = () => new Date(clock);
  const resolve = async () => [{ address: "93.184.215.14", family: 4 as const }];
  const first = await makeTestApi();
  const notifier = createNotifier({ db: first.db, now, resolve, fetch: async () => ({ status: 200, body: null }) });
  const api = await makeTestApi({
    db: first.db,
    now,
    notifier,
    resolve,
    slo: createSloService({ db: first.db, now }),
    // The limits per caller are not what is tried here: each request has a caller of its own.
    clientAddress: () => `10.${(caller >> 8) & 255}.${caller & 255}.1`,
    signIn: {
      sink: {
        send(_address, sent) {
          code = sent;
        },
      },
      codesPerDay: 1e9,
      codesPerClientPerDay: 1e9,
      codesPerAddressPerDay: 1e9,
    },
    webauthn: { rpId: "example.com", rpName: "Airverse", origin: "https://console.example.com" },
    prove: {
      resolver: { txt: async () => [[record]], addresses: async () => ["93.184.215.14"] },
      fetcher: async () => ({ ok: false, reason: "status" }),
    },
    opsToken: OPS_TOKEN,
    vitalsToken: VITALS_TOKEN,
  });
  await syncAdvisories(api.db, fixtureSource([EXAMPLE_ADVISORY]));
  const detector = createDetector({ db: api.db, bus: api.bus, notifier, now, logger: api.logger });
  detector.start();

  const { organization, admin_key } = await createOrganization(api);
  const { app, shield_key } = await createAppFor(api, admin_key.key);
  const signIn = async (email: string) => {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code }));
    return SessionResponseSchema.parse(await verified.json()).session;
  };
  const session = await signIn("a@example.com");
  await api.app.request("/v1/me/organizations/claim", json({ admin_key: admin_key.key }, bearer(session.token)));
  const member = { ...bearer(session.token), [ORGANIZATION_HEADER]: organization.id };
  const credentials = [
    {},
    bearer(admin_key.key),
    bearer(shield_key.key),
    bearer(session.token),
    member,
    bearer(OPS_TOKEN),
    bearer(VITALS_TOKEN),
  ];

  /** The newest id of each kind. The credentials' own never enter: a request must not end the next one's. */
  const ids: Record<string, string> = { app: app.id };
  /** Kinds of which one is chosen below, and stays. */
  const chosen = new Set(["app", "usr", "inc"]);
  const ID = /\b([a-z]{2,3})_[0-9a-f]{24}\b/g;
  const own = new Set([organization.id]);
  for (const [path, headers] of [["/v1/keys", bearer(admin_key.key)] as const, ["/v1/me/sessions", member] as const]) {
    const listed = await (await api.app.request(path, { headers })).text();
    for (const [id] of listed.matchAll(ID)) own.add(id);
  }
  const sessionId = [...own].find((id) => id.startsWith("ses_")) as string;
  let nonce = "0".repeat(32);
  const keep = (text: string): void => {
    for (const [id, prefix] of text.matchAll(ID)) {
      if (!own.has(id) && prefix !== undefined && !chosen.has(prefix)) ids[prefix] = id;
    }
    nonce = /"nonce":"([0-9a-f]{32})"/.exec(text)?.[1] ?? nonce;
    record = /airverse-verification=[A-Za-z0-9_-]+/.exec(text)?.[0] ?? record;
  };

  const send: Service["send"] = async (target, init) => {
    clock += 1_000;
    caller += 1;
    await markSteppedUp(api.db, sessionId, now(), "passkey");
    const answer = await api.app.request(target, init);
    const text = await answer.text();
    await detector.flush();
    if (answer.status < 400) keep(text);
    return { status: answer.status, type: answer.headers.get("content-type"), text };
  };

  const reason = "Test change";
  const bodies: Record<string, () => unknown> = {
    "POST /v1/organizations": () => ({ name: "Acme" }),
    "POST /v1/apps": () => ({ name: "Shop" }),
    "POST /v1/apps/:appId/builds": () => ({
      manifest: {
        ...EXAMPLE_BUILD_MANIFEST,
        app_id: app.id,
        build_id: `bld_${caller.toString(16).padStart(24, "0")}`,
        // A Canary belongs to one Build: the first.
        ...(ids.bld === undefined ? { canaries: EXAMPLE_CANARIES } : {}),
        route_count: EXAMPLE_ROUTE_INVENTORY.length,
        routes_digest: routesDigest(EXAMPLE_ROUTE_INVENTORY),
        logic_count: EXAMPLE_LOGIC.functions.length,
        logic_digest: logicDigest(EXAMPLE_LOGIC),
      },
      routes: EXAMPLE_ROUTE_INVENTORY,
      logic: EXAMPLE_LOGIC,
    }),
    "POST /v1/attest/challenge": () => ({ app_id: app.id, config_nonce: "A".repeat(22) }),
    "POST /v1/attest": () => ({
      app_id: app.id,
      nonce,
      device: "A".repeat(22),
      signals: ["webdriver"],
      cnf: { jkt: jwkThumbprint(jwk), jwk },
      integrity: { build: ids.bld, files: [{ i: 0, h: B64 }], skipped: 0 },
    }),
    "POST /v1/beacon": () => ({ a: app.id, t: "0a1b2c3d", o: "https://clone.example", g: "x" }),
    "POST /v1/ops/vitals": () => ({ lcp_ms: 1200, inp_ms: 80, cls: 0.02 }),
    "POST /v1/auth/email/start": () => ({ email: `b${caller}@example.com` }),
    "POST /v1/auth/email/verify": () => ({ email: "a@example.com", code }),
    "POST /v1/auth/passkey/verify": () => ({
      id: B64,
      client_data_json: Buffer.from('{"type":"webauthn.get","challenge":"AAAA"}').toString("base64url"),
      authenticator_data: B64,
      signature: B64,
      user_handle: B64,
    }),
    "POST /v1/me/organizations": () => ({ name: "Mine" }),
    "POST /v1/me/organizations/claim": () => ({ admin_key: admin_key.key }),
    "POST /v1/me/step-up/code": () => ({ code }),
    "POST /v1/me/passkeys": () => ({
      name: "Laptop",
      id: B64,
      client_data_json: Buffer.from('{"type":"webauthn.create","challenge":"AAAA"}').toString("base64url"),
      attestation_object: B64,
    }),
    "POST /v1/me/step-up": () => ({ id: B64, client_data_json: B64, authenticator_data: B64, signature: B64 }),
    // The second one touches a Canary: that opens an Incident with a network and an Actor.
    "POST /v1/events": () =>
      batchOf([
        shieldEvent(clock),
        shieldEvent(clock, {
          signals: [{ id: `canary.touched:${EXAMPLE_CANARIES[0]?.id}`, confidence: 1 }],
          actor: { ip_prefix: "203.0.113.0/24", ip_hash: `iph_${"0".repeat(32)}` },
        }),
      ]),
    "POST /v1/inventory": () => EXAMPLE_INVENTORY,
    "PUT /v1/apps/:appId/policies/:environment": () => ({ rules: [EXAMPLE_POLICY_RULE, EXAMPLE_LIMIT_RULE] }),
    "POST /v1/apps/:appId/policies/:environment/rollback": () => ({ version: 1 }),
    "POST /v1/apps/:appId/policy/simulate": () => ({ environment: "development", rules: [EXAMPLE_POLICY_RULE] }),
    "PUT /v1/apps/:appId/environments/:environment/safe-mode": () => ({ on: true }),
    "PUT /v1/apps/:appId/guard-switch": () => ({ level: "off", reason }),
    "POST /v1/alert-channels": () => ({ kind: "webhook", name: "Ops", url: "https://hooks.example.com/a" }),
    "POST /v1/alert-recipients/confirm": () => ({ token: B64 }),
    "POST /v1/allowlist": () => ({ cidr: `198.51.${caller & 255}.0/24`, note: "Office" }),
    "POST /v1/targets": () => ({ host: `shop${caller}.acme-shop.io` }),
    "POST /v1/targets/:targetId/verify": () => ({}),
    "POST /v1/rules-of-engagement": () => ({
      scope: [ids.tgt],
      exclusions: EXAMPLE_RULES_OF_ENGAGEMENT.exclusions,
      intensity: EXAMPLE_RULES_OF_ENGAGEMENT.intensity,
      window: EXAMPLE_RULES_OF_ENGAGEMENT.window,
      contacts: EXAMPLE_RULES_OF_ENGAGEMENT.contacts,
      confirm: confirmationPhrase(EXAMPLE_RULES_OF_ENGAGEMENT.intensity),
    }),
    "POST /v1/prove/authorize": () => ({ host: "shop.acme-shop.io", path: "/a", intensity: "passive", at: now() }),
    "POST /v1/campaigns": () => ({ target_id: ids.tgt, intensity: "passive", confirm: "yes", staging: true }),
    "POST /v1/members/invitations": () => ({ email: `c${caller}@example.com`, role: "admin" }),
    "PATCH /v1/members/:userId": () => ({ role: "admin" }),
    "PUT /v1/members/:userId/apps/:appId": () => ({ role: "viewer" }),
    "POST /v1/keys": () => ({ name: "CI", expires_in_days: 30 }),
    "POST /v1/subjects/export": () => ({ ip_hash: `iph_${"0".repeat(32)}` }),
    "POST /v1/subjects/erase": () => ({ ip_hash: `iph_${"0".repeat(32)}` }),
    "PUT /v1/organization/retention": () => ({ event_retention_days: 90 }),
    "PATCH /v1/incidents/:incidentId": () => ({ status: "acknowledged" }),
    "POST /v1/incidents/:incidentId/containments": () => ({
      target: { kind: "actor", ip_hash: `iph_${"0".repeat(32)}` },
      ttl_s: 3600,
    }),
    "POST /v1/findings/:findingId/ignore": () => ({ reason, until: new Date(clock + 864e5).toISOString() }),
    "POST /v1/apps/:appId/patches/:patchId/mode": () => ({ environment: "development", mode: "monitor" }),
    "POST /v1/apps/:appId/builds/:buildId/assessments": () => ({ tier: "T1" }),
    "POST /v1/ops/guard": () => ({ level: "on", reason }),
    "POST /v1/ops/guard/apps/:appId": () => ({ level: "on", reason }),
  };
  /** One of the things that must be there for the rest. */
  const made = async (target: string, init: RequestInit): Promise<string> => {
    const { status, text } = await send(target, init);
    if (status >= 400) throw new Error(`${target} answered ${text}`);
    return text;
  };
  await made(`/v1/apps/${app.id}/builds`, json(bodies["POST /v1/apps/:appId/builds"]?.(), bearer(admin_key.key)));
  await made("/v1/events", json(bodies["POST /v1/events"]?.(), bearer(shield_key.key)));
  ids.inc = /inc_[0-9a-f]{24}/.exec(await made("/v1/incidents", { headers: member }))?.[0] ?? "";
  /** Somebody else in the Organization, with one App: whom the member routes are about. */
  const joined = async (): Promise<void> => {
    const email = `other${caller}@example.com`;
    const other = bearer((await signIn(email)).token);
    const grants = [{ app_id: app.id, role: "viewer" }];
    await made("/v1/members/invitations", json({ email, role: "member", grants }, withReason(member)));
    await made(`/v1/me/invitations/${ids.inv}/accept`, json({}, other));
    ids.usr = /usr_[0-9a-f]{24}/.exec(await made("/v1/me", { headers: other }))?.[0] ?? "";
  };
  await joined();
  if (ids.inc === "" || ids.usr === "") throw new Error("There is no Incident, or nobody else in the Organization.");

  const nameOf = ({ method, path }: Route): string => `${method} ${path}`;
  const bodyOf: Service["bodyOf"] = (route) =>
    // Asked for in JSON, so that a date in a body is what a client would send.
    JSON.parse(JSON.stringify(bodies[nameOf(route)]?.() ?? (route.path.startsWith("/v1/ops/") ? { reason } : {})));

  const pathOf: Service["pathOf"] = (route, others = []) => {
    let place = 0;
    return route.path.replace(/(?:([\w-]+)\/)?:(\w+)/g, (_, front: string | undefined, name: string) => {
      const prefix = PREFIXES[name] ?? PREFIXES[front ?? ""];
      const known =
        name === "environment"
          ? "development"
          : name === "version"
            ? "1"
            : name === "patchId"
              ? "vp_qs_proto_query_key"
              : prefix === undefined
                ? undefined
                : ids[prefix];
      const id = others[place++] ?? known ?? `${prefix ?? name}_${HEX}`;
      return `${front === undefined ? "" : `${front}/`}${encodeURIComponent(id.toWellFormed())}`;
    });
  };

  const byName = new Map(api.app.routes.map(({ method, path }) => [`${method} ${path}`, { method, path }]));
  const routes = [...byName.values()].filter(
    ({ method, path }) => method !== "ALL" && !LEFT_OUT.some((each) => each.test(path)),
  );
  const missing = Object.keys(bodies).filter((name) => !byName.has(name));
  if (missing.length > 0) throw new Error(`There is no route ${missing.join(", ")}.`);

  // Each route is met once by every credential, those that make something first: then the others find it there.
  const order = Object.keys(bodies);
  const doors = new Map<string, number[]>();
  for (const route of [...routes].sort((a, b) => place(order, nameOf(a)) - place(order, nameOf(b)))) {
    const through: number[] = [];
    // Nothing is deleted here: the door is the same for what is not there.
    const met = route.method === "DELETE" ? pathOf(route).replace(/_[0-9a-f]{24}/g, `_${HEX}`) : undefined;
    for (const [who, headers] of credentials.entries()) {
      const { text } = await send(met ?? pathOf(route), {
        method: route.method,
        headers: { ...withReason(headers), "content-type": "application/json" },
        ...(route.method === "GET" ? {} : { body: JSON.stringify(bodyOf(route)) }),
      });
      if (!AT_THE_DOOR.some((type) => text.includes(`/problems/${type}"`))) through.push(who);
    }
    doors.set(nameOf(route), through);
  }
  return {
    api,
    routes,
    credentials,
    welcome: (route) => doors.get(nameOf(route)) ?? [],
    bodyOf,
    pathOf,
    async send(target, init) {
      const answer = await send(target, init);
      // Where somebody was sent away another comes, for the requests about a member that follow.
      const gone = init.method === "DELETE" && target.startsWith(`/v1/members/${ids.usr}?`) && answer.status < 400;
      if (gone) await joined();
      return answer;
    },
  };
}

/** Where `name` stands in `order`; after all of them where it does not. */
const place = (order: string[], name: string): number => (order.includes(name) ? order.indexOf(name) : order.length);
