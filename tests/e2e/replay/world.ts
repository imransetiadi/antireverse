// Where the detection replay runs (ticket 33): the real API with its Detector, two Apps — `shop` with the Rules the
// documentation recommends, `plain` with none —, each behind the real Shield, and one clock for all of them that the
// replay moves. Requests go over HTTP, one at a time, in the order of their times.
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http, { type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type RunningApi, startApi } from "@antireverse/api";
import {
  ATTESTATION_HEADER,
  AttestResponseSchema,
  type Canary,
  ChallengeResponseSchema,
  CONTENT_HASH_HEADER,
  CreateAppResponseSchema,
  CreateOrganizationResponseSchema,
  cidrContains,
  DETECTION_RULES,
  type DetectionRuleKey,
  ListIncidentsResponseSchema,
  type PolicyRuleInput,
  SIGNATURE_HEADER,
} from "@antireverse/protocol";
import { jwkThumbprint, signRequestForTest } from "@antireverse/protocol/server";
import { createShield, type Shield } from "@antireverse/shield-node";
import {
  type AttackSession,
  type AttestStep,
  type BenignSession,
  FORM_TYPE,
  type HttpStep,
  PARTNERS,
  type Step,
  type Target,
} from "./corpus.ts";
import type { AttackOutcome, BenignOutcome } from "./judge.ts";
import { createShop } from "./shop.ts";

const root = fileURLToPath(new URL("../../..", import.meta.url));
const tsx = join(root, "node_modules/tsx/dist/cli.mjs");
const KEY_ENV = "AR_REPLAY_ADMIN_KEY";
const ENVIRONMENT = "development";
const SHOP_ORIGIN = "https://shop.example";
const DAY = 86_400_000;
/** Shield's Events reach the API at most this much later on the replay's clock. */
const FLUSH_EVERY_MS = 10_000;
/** After the last request the API still tells what it held for a minute, or could only judge then. */
const SETTLED_MS = 120_000;
/**
 * Before a day and before an attack session: more than a rule looks back (`distributed-stuffing`: a week), so that no
 * attack is what was usual before the next.
 */
const BETWEEN_SESSIONS_MS = 8 * DAY;
/** An Attestation Token lives five minutes: a new one well before that. */
const TOKEN_MS = 120_000;
/** Versions the catalog's advisories cover, so that every Virtual patch is active. */
const VULNERABLE = { qs: "6.10.1", lodash: "4.17.11", xml2js: "0.4.23" };

/** What the documentation tells a customer to publish. */
const RULES: PolicyRuleInput[] = [
  { name: "Admin area", path: "/api/admin/**", mode: "enforce" },
  { name: "Signed orders", path: "/api/orders", methods: ["POST"], requires: "signature", mode: "enforce" },
  {
    name: "Login protection",
    path: "/api/login",
    methods: ["POST"],
    limit: { requests: 10, window_s: 300, key: "ip", count: "failures" },
    mode: "enforce",
  },
];

export interface World {
  /** Requests sent so far. */
  sent(): number;
  /** Runs the sessions of one day together, in the order of their times. */
  benignDay(sessions: readonly BenignSession[]): Promise<BenignOutcome[]>;
  /** Runs one attack session, alone, and resolves the Incidents it opened. */
  attack(session: AttackSession): Promise<AttackOutcome>;
  close(): Promise<void>;
}

interface Site {
  appId: string;
  shield: Shield;
  server: http.Server;
  port: number;
}
interface Build {
  id: string;
  beaconToken: string;
  canaries: Canary[];
  /** The hashes of the marker's files, as a browser reports them. */
  hashes: string[];
}

/** What one Detection covers, or those of one Incident together, per network, origin and login route. */
interface Standing {
  rule: DetectionRuleKey;
  app_id: string;
  ip_prefix: string | null;
  origin: string | null;
  route: string | null;
  from: Date;
  to: Date;
}

function run(args: string[], cwd: string, env: Record<string, string>): Promise<string> {
  return new Promise((resolve, reject) => {
    const options = { cwd, env: { ...process.env, ...env }, maxBuffer: 16 * 1024 * 1024 };
    execFile(process.execPath, [tsx, ...args], options, (error, stdout, stderr) => {
      if (error === null) resolve(String(stdout));
      else reject(new Error(`${args[0]?.slice(root.length)} failed: ${String(stderr).slice(-2_000)}`));
    });
  });
}

/** The proxy in front of the shop is trusted: the client is what it forwards. */
const forwardedFor = (req: unknown) => (req as IncomingMessage).headers["x-forwarded-for"] as string | undefined;

const wireHash = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("base64url");

export async function createWorld(): Promise<World> {
  const temp = mkdtempSync(join(tmpdir(), "airverse-replay-"));
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const closers: (() => Promise<void> | void)[] = [
    () => rmSync(temp, { recursive: true, force: true }),
    () => agent.destroy(),
  ];
  const close = async () => {
    for (const closer of closers.splice(0).reverse()) await closer();
  };
  // Midnight, tomorrow: always the same place in every fixed window, and never behind the machine's clock.
  let clock = (Math.floor(Date.now() / DAY) + 1) * DAY;
  let sent = 0;
  let waitingSince: number | null = null;

  try {
    const dataDir = join(temp, "data", "pg");
    mkdirSync(join(temp, "data"));
    await run(
      [join(root, "apps/api/src/vulns/cli.ts"), "--fixture", join(root, "tests/e2e/fixtures/replay-advisories.json")],
      root,
      { AR_DATA_DIR: dataDir },
    );
    const api: RunningApi = await startApi({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      now: () => new Date(clock),
      logger: { info() {}, warn() {} },
      smtp: null,
      publicOrganizations: true,
    });
    closers.push(() => api.close());

    const call = async (
      method: string,
      path: string,
      options: { key?: string; body?: unknown; origin?: string } = {},
    ) => {
      const response = await fetch(`${api.url}${path}`, {
        method,
        headers: {
          ...(options.key === undefined ? {} : { authorization: `Bearer ${options.key}` }),
          ...(options.body === undefined ? {} : { "content-type": "application/json" }),
          ...(options.origin === undefined ? {} : { origin: options.origin }),
          "x-airverse-reason": "Detection replay",
        },
        ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
      });
      const text = await response.text();
      if (!response.ok) throw new Error(`${method} ${path.replace(/_[0-9a-f]{24}/g, "_…")}: ${response.status}`);
      return text === "" ? null : JSON.parse(text);
    };

    const organization = CreateOrganizationResponseSchema.parse(
      await call("POST", "/v1/organizations", { body: { name: "Replay" } }),
    );
    const key = organization.admin_key.key;
    const organizationId = organization.organization.id;
    const { public_key: policyPublicKey } = (await call("GET", "/v1/signing-key")) as { public_key: string };

    const site = async (name: Target): Promise<Site> => {
      const created = CreateAppResponseSchema.parse(await call("POST", "/v1/apps", { key, body: { name } }));
      const shield = createShield({
        key: created.shield_key.key,
        endpoint: api.url,
        policyPublicKey,
        now: () => clock,
        clientAddress: forwardedFor,
        actorKey: randomBytes(32).toString("base64url"),
        // The replay flushes by its own clock.
        flushIntervalMs: 3_600_000,
        bodyVerified: { types: ["application/json", "application/x-www-form-urlencoded", "application/xml"] },
        inventory: false,
        logger: { warn() {} },
      });
      const server = http.createServer(createShop(shield));
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      closers.push(async () => {
        await shield.close();
        server.closeAllConnections();
        await new Promise<void>((resolve) => server.close(() => resolve()));
      });
      return { appId: created.app.id, shield, server, port: (server.address() as AddressInfo).port };
    };
    const sites: Record<Target, Site> = { shop: await site("shop"), plain: await site("plain") };
    await call("PUT", `/v1/apps/${sites.shop.appId}/policies/${ENVIRONMENT}`, {
      key,
      body: { rules: RULES, expected_version: 0 },
    });

    for (const cidr of PARTNERS) {
      await call("POST", "/v1/allowlist", { key, body: { cidr, note: "Partner", app_id: sites.shop.appId } });
    }

    const build = await registerBuild(temp, api.url, key, sites.shop.appId);
    const refresh = async () => {
      for (const { shield } of Object.values(sites)) await shield.refreshPolicy();
    };
    await refresh();
    const applied = sites.shop.shield.stats();
    if (applied.policyRules !== RULES.length || applied.lastPolicyError !== null) {
      throw new Error(`Shield did not apply the Policy: ${JSON.stringify(applied)}`);
    }

    // --- Guard, as far as the replay needs it: a session key, a token, signatures -------------------------------
    const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const { x, y } = pair.publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const jwk = { kty: "EC" as const, crv: "P-256" as const, x, y };
    let token: { value: string; jti: string; at: number } | null = null;

    async function attest(files: AttestStep["files"] | null): Promise<string> {
      const { nonce } = ChallengeResponseSchema.parse(
        await call("POST", "/v1/attest/challenge", { body: { app_id: sites.shop.appId } }),
      );
      const changed = (n: number) => files === "all-changed" || (files === "one-changed" && n === 0);
      const listed = build.hashes.map((h, i) => ({ i, h: changed(i) ? wireHash(randomBytes(32)) : h }));
      // A page that could not hash one of its files leaves it out and says so.
      if (files === "some-skipped") listed.pop();
      const integrity = { build: build.id, files: listed, skipped: build.hashes.length - listed.length };
      const answer = await call("POST", "/v1/attest", {
        origin: SHOP_ORIGIN,
        body: {
          app_id: sites.shop.appId,
          nonce,
          device: randomBytes(16).toString("base64url"),
          signals: [],
          cnf: { jkt: jwkThumbprint(jwk), jwk },
          ...(files === null || files === "no-report" ? {} : { integrity }),
        },
      });
      return AttestResponseSchema.parse(answer).token;
    }

    async function signed(step: HttpStep): Promise<Record<string, string>> {
      if (token === null || clock - token.at > TOKEN_MS) {
        const value = await attest(null);
        const claims = JSON.parse(Buffer.from(value.split(".")[1] ?? "", "base64url").toString()) as { jti: string };
        token = { value, jti: claims.jti, at: clock };
      }
      const contentSha256 = wireHash(step.body ?? "");
      const signature = signRequestForTest({
        privateKey: pair.privateKey,
        method: step.method,
        target: step.path,
        contentType: step.type ?? "",
        contentSha256,
        jti: token.jti,
        t: Math.floor(clock / 1_000),
      });
      return { [ATTESTATION_HEADER]: token.value, [SIGNATURE_HEADER]: signature, [CONTENT_HASH_HEADER]: contentSha256 };
    }

    // --- Sending -----------------------------------------------------------------------------------------------
    /** The request of a decoy: the Build's own Canary where the step wants it. */
    function withCanary(step: HttpStep): HttpStep & { headers: Record<string, string> } {
      const decoyKey = build.canaries.find((canary) => canary.kind === "key")?.value ?? "";
      const [route = "", exportRoute = ""] = build.canaries.flatMap((c) => (c.kind === "route" ? [c.value] : []));
      const line = `void {apiKey:"${decoyKey}",internalApi:"${route}",exportUrl:"${exportRoute}"};`;
      switch (step.canary) {
        case "bearer":
          return { ...step, headers: { authorization: `Bearer ${decoyKey}` } };
        case "basic":
          return { ...step, headers: { authorization: `Basic ${Buffer.from(`${decoyKey}:`).toString("base64")}` } };
        case "x-api-key":
        case "x-auth-token":
          return { ...step, headers: { [step.canary]: decoyKey } };
        case "query":
          return { ...step, path: `${step.path}?api_key=${encodeURIComponent(decoyKey)}`, headers: {} };
        case "query-token":
          return { ...step, path: `${step.path}?token=${decoyKey}`, headers: {} };
        case "route":
          return { ...step, path: route, headers: {} };
        case "route-encoded":
          return { ...step, path: route.replace(/[a-z]$/, (c) => `%${c.charCodeAt(0).toString(16)}`), headers: {} };
        case "cookie":
          return { ...step, headers: { cookie: `key=${decoyKey}` } };
        case "json-body":
          return { ...step, body: JSON.stringify({ api_key: decoyKey }), headers: {} };
        case "form-body":
          return { ...step, type: FORM_TYPE, body: `api_key=${decoyKey}`, headers: {} };
        case "quoted-report":
          return { ...step, body: JSON.stringify({ error: "x is null", source: line, line: 1 }), headers: {} };
        case "quoted-post":
          return { ...step, type: FORM_TYPE, body: new URLSearchParams({ text: line }).toString(), headers: {} };
        default:
          return { ...step, headers: {} };
      }
    }

    function request(target: Target, step: HttpStep, headers: Record<string, string>): Promise<number> {
      return new Promise((resolve, reject) => {
        const outgoing = http.request(
          {
            host: "127.0.0.1",
            port: sites[target].port,
            agent,
            method: step.method,
            path: step.path,
            headers: {
              "x-forwarded-for": step.client,
              ...(step.user === undefined ? {} : { "x-user": step.user }),
              ...(step.fate === undefined ? {} : { "x-fate": step.fate }),
              ...(step.type === undefined ? {} : { "content-type": step.type }),
              ...(step.body === undefined ? {} : { "content-length": String(Buffer.byteLength(step.body)) }),
              ...headers,
            },
          },
          (response) => {
            response.resume();
            response.on("end", () => resolve(response.statusCode ?? 0));
          },
        );
        outgoing.on("error", (error) => (step.fate === "dropped" ? resolve(0) : reject(error)));
        outgoing.end(step.body);
      });
    }

    /** Sends what the Shields hold, and waits for the verdict on everything sent. */
    async function flush(): Promise<void> {
      waitingSince = null;
      for (const { shield } of Object.values(sites)) await shield.flush();
      await api.judged();
    }

    /** The end of a day or of an attack: nobody comes any more, and the clock goes on. */
    async function settle(): Promise<void> {
      await flush();
      clock += SETTLED_MS;
      await flush();
    }

    /** Moves the clock, never back. Events that would have been sent by then are sent first. */
    async function moveTo(time: number): Promise<void> {
      if (waitingSince !== null && time - waitingSince >= FLUSH_EVERY_MS) await flush();
      if (time > clock) clock = time;
    }

    /** `captured`: the signed headers this session holds, by request; the first one that asks for them makes them. */
    async function send(target: Target, step: Step, captured: Map<string, Record<string, string>>): Promise<void> {
      sent++;
      if (step.kind === "beacon") {
        const response = await fetch(`${api.url}/v1/beacon`, {
          method: "POST",
          headers: { "content-type": "text/plain;charset=UTF-8", origin: step.origin },
          body: JSON.stringify({ a: sites.shop.appId, t: build.beaconToken, o: step.origin, g: step.google ?? "," }),
        });
        if (response.status !== 204) throw new Error(`POST /v1/beacon: ${response.status}`);
        return api.judged();
      }
      if (step.kind === "attest") {
        await attest(step.files);
        return api.judged();
      }
      const { headers, ...resolved } = withCanary(step);
      if (step.signing === "captured") {
        const same = `${step.method} ${step.path} ${step.body}`;
        const held = captured.get(same) ?? (await signed(resolved));
        captured.set(same, held);
        Object.assign(headers, held);
      } else if (step.signing === "fresh" && target === "shop") {
        Object.assign(headers, await signed(resolved));
      }
      waitingSince ??= clock;
      await request(target, resolved, headers);
    }

    async function openIncidents(): Promise<{ id: string; rule: DetectionRuleKey }[]> {
      const { incidents } = ListIncidentsResponseSchema.parse(await call("GET", "/v1/incidents?status=open", { key }));
      return incidents;
    }

    /** What opened, resolved: the next Detection opens an Incident of its own. */
    async function takeIncidents(): Promise<DetectionRuleKey[]> {
      const rules = new Set<DetectionRuleKey>();
      // The list has a limit: until nothing is open.
      for (;;) {
        const open = await openIncidents();
        if (open.length === 0) return [...rules];
        for (const { id, rule } of open) {
          rules.add(rule);
          await call("PATCH", `/v1/incidents/${id}`, { key, body: { status: "resolved" } });
        }
      }
    }

    // One report of the untouched files arms the check for tampered Builds.
    await attest("registered");
    await api.judged();
    // The vulnerable packages of the Build opened Incidents of their own: they are no traffic.
    await takeIncidents();
    clock += FLUSH_EVERY_MS;

    return {
      sent: () => sent,

      async benignDay(sessions) {
        await moveTo(clock + BETWEEN_SESSIONS_MS);
        await refresh();
        const start = clock;
        const timeline = sessions.flatMap((session, n) =>
          session.steps.map((step) => ({ n, at: start + session.start + step.at, target: session.target, step })),
        );
        timeline.sort((a, b) => a.at - b.at || a.n - b.n);
        const captured = sessions.map(() => new Map<string, Record<string, string>>());
        for (const { n, at, target, step } of timeline) {
          await moveTo(at);
          await send(target, step, captured[n] ?? new Map());
        }
        await settle();

        // A rule that counts accuses a network: whoever came from it between the Incident's first Detection and its last
        // is under it. One about a login route accuses everybody who used the route in that time. A rule that one request
        // sets off names that request, and nobody beside it.
        const { rows } = await api.db.tx({ organizationId }, (q) =>
          q.query<Standing>(
            `SELECT rule, app_id, ip_prefix, origin, route, min(window_start) AS "from", max(window_end) AS "to"
             FROM detections WHERE detected_at >= $1
             GROUP BY CASE WHEN rule = ANY($2) THEN id ELSE incident_id END, rule, app_id, ip_prefix, origin, route`,
            [new Date(start), DETECTION_RULES.filter((rule) => rule.threshold === 1).map((rule) => rule.key)],
          ),
        );
        const covers = (row: Standing, { at, target, step }: (typeof timeline)[number]) => {
          if (row.app_id !== sites[target].appId || at < row.from.getTime()) return false;
          // The same origin, or the same change, again is not recorded a second time: it counts from the first on.
          if (step.kind === "beacon") return row.rule === "clone-origin" && row.origin === step.origin;
          if (step.kind === "attest") {
            const first = (other: (typeof timeline)[number]) =>
              other.step.kind === "attest" && other.step.files === step.files && other.at === row.from.getTime();
            return row.rule === "tampered-build" && timeline.some(first);
          }
          if (at > row.to.getTime()) return false;
          // Where a Detection has a network and a route, it accuses the network: a walk is over many paths of one
          // template, and so is what somebody reads. Without a network it accuses whoever used the route.
          if (row.route !== null && row.ip_prefix === null)
            return row.route === `${step.method} ${step.path.split("?")[0]}`;
          return row.ip_prefix !== null && cidrContains(row.ip_prefix, step.client);
        };
        const rules = sessions.map(() => new Set<DetectionRuleKey>());
        for (const row of rows) {
          const under = timeline.filter((entry) => covers(row, entry));
          if (under.length === 0) throw new Error(`An Incident of ${row.rule} covers no session.`);
          for (const { n } of under) rules[n]?.add(row.rule);
        }
        await takeIncidents();
        return sessions.map(({ persona, target, madeFor, steps }, n) => ({
          persona,
          target,
          madeFor,
          kinds: [...new Set(steps.map((step) => step.kind))],
          rules: [...(rules[n] ?? [])],
        }));
      },

      async attack({ pack, variant, target, steps }) {
        await moveTo(clock + BETWEEN_SESSIONS_MS);
        await refresh();
        const start = clock;
        const captured = new Map<string, Record<string, string>>();
        for (const step of steps) {
          await moveTo(start + step.at);
          await send(target, step, captured);
        }
        await settle();
        return { pack, variant, target, rules: await takeIncidents() };
      },

      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}

/** Hardens the reference bundle and registers the Build with a vulnerable lockfile, as a deploy does. */
async function registerBuild(temp: string, endpoint: string, key: string, appId: string): Promise<Build> {
  const bundle = join(temp, "bundle", "web");
  const out = join(temp, "protected");
  const work = join(temp, "ci");
  mkdirSync(work);
  cpSync(join(root, "apps/range/web"), bundle, { recursive: true });
  const packages: Record<string, unknown> = { "": { name: "shop", version: "1.0.0" } };
  for (const [name, version] of Object.entries(VULNERABLE)) packages[`node_modules/${name}`] = { version };
  writeFileSync(
    join(work, "package-lock.json"),
    JSON.stringify({ name: "shop", version: "1.0.0", lockfileVersion: 3, packages }),
  );
  const stdout = await run(
    [
      join(root, "packages/harden/src/cli.ts"),
      "harden",
      bundle,
      "--profile",
      "balanced",
      "--seed",
      "33",
      "--out",
      out,
      "--json",
      "--origin",
      SHOP_ORIGIN,
      "--register",
      "--endpoint",
      endpoint,
      "--key-env",
      KEY_ENV,
      "--app",
      appId,
      "--environment",
      ENVIRONMENT,
      "--build-version",
      "33.0.0",
    ],
    work,
    { [KEY_ENV]: key },
  );
  const report = JSON.parse(stdout) as {
    canaries: Canary[];
    beacon: { token: string };
    integrity_marker: { files: string[] };
    registered: { build_id: string };
  };
  return {
    id: report.registered.build_id,
    beaconToken: report.beacon.token,
    canaries: report.canaries,
    hashes: report.integrity_marker.files.map((path) => wireHash(readFileSync(join(out, path)))),
  };
}
