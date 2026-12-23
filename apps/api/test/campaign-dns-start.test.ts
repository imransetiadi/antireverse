import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import { type AddressInfo, createServer as createPlainServer } from "node:net";
import {
  type CampaignExchange,
  challengeRecordName,
  dnsChallengeValue,
  type RoeWindow,
  STAND_IN_ENGINE,
  VERIFICATION_FILE_PATH,
} from "@antireverse/protocol";
import { generateVerificationToken, newId } from "@antireverse/protocol/server";
import { standInEngine } from "@antireverse/prove";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { GateRecord } from "../src/campaign/gate.ts";
import { type CampaignEngineRunner, createCampaignRunner } from "../src/campaign/runner.ts";
import { type Authorize, createAuthorize } from "../src/prove/authorize.ts";
import type { Resolver } from "../src/prove/verify.ts";
import { auditEntriesAfter } from "../src/stores/audit.ts";
import {
  endCampaign,
  findCampaign,
  hasOwnershipRequest,
  insertCampaign,
  insertCampaignRequest,
  listCampaignRequests,
} from "../src/stores/campaigns.ts";
import { insertVersion } from "../src/stores/rules-of-engagement.ts";
import { insertTarget, recordCheck } from "../src/stores/targets.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 50 (D-370, D-371): the DNS record alone proves ownership when a Campaign starts. The runner against a real
// local TLS target (loopback, test CA) and a resolver whose TXT answers the test sets: with the record in place no
// request for the well-known file reaches the target; without it the start falls back to the file, as before.

const fixture = (name: string) => readFileSync(new URL(`./fixtures/prove-tls/${name}`, import.meta.url), "utf8");
const HOST = "shop.acme-shop.io";
const PROBE = "/api/admin/reports";
// A Monday, 10:00 UTC.
const T0 = Date.parse("2026-11-16T10:00:00.000Z");
const ALWAYS: RoeWindow = { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: "24:00" };

describe("slice 50: a Campaign starts on the DNS record alone", () => {
  let api: TestApi;
  let server: Server;
  let port = 0;
  let clock = T0;
  const now = () => new Date(clock);
  /** What reached the target. */
  let hits: string[] = [];
  /** The tokens the target serves as its well-known file, by Campaign; none: 404. */
  const served = new Map<string, string>();
  /** The TXT answers by record name: records, an error to reject with, or "hang" for a lookup that never answers. */
  const txt = new Map<string, string[][] | Error | "hang">();
  /** The names TXT was asked for, and how many address lookups were made. */
  let asked: string[] = [];
  let addressLookups = 0;
  /** The Campaigns of the running test. */
  const seeded: Seeded[] = [];
  /** Runs while the address is looked up: what changes between the first start checks and the claim. */
  let duringAddresses: (() => Promise<void>) | null = null;
  /** The runner's log lines. */
  let lines: string[] = [];
  const logger = { info: (line: string) => void lines.push(line), warn: (line: string) => void lines.push(line) };
  let n = 0;

  const resolver: Resolver = {
    txt(name) {
      asked.push(name);
      const answer = txt.get(name);
      if (answer === "hang") return new Promise(() => {});
      if (answer instanceof Error) return Promise.reject(answer);
      if (answer === undefined) return Promise.reject(Object.assign(new Error("no such name"), { code: "ENOTFOUND" }));
      return Promise.resolve(answer);
    },
    async addresses() {
      addressLookups++;
      await duringAddresses?.();
      return ["127.0.0.1"];
    },
  };

  beforeAll(async () => {
    api = await makeTestApi({ now });
    server = createServer({ key: fixture("key.pem"), cert: fixture("cert.pem") }, (req, res) => {
      hits.push(`${req.method} ${req.url}`);
      const token = served.get(String(req.headers["x-airverse-campaign"]));
      if (req.url === VERIFICATION_FILE_PATH) {
        if (token === undefined) {
          res.statusCode = 404;
          res.end("not found");
        } else res.end(`${token}\n`);
      } else res.end('{"reports":[]}');
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await api.close();
  });
  beforeEach(async () => {
    // A Campaign that a test left queued on purpose is not the next test's: it ends here.
    for (const { organizationId, campaignId } of seeded.splice(0)) {
      await api.db.tx({ organizationId }, (q) =>
        endCampaign(q, campaignId, { reason: "campaigns_disabled", started: false, checks: null, at: now() }),
      );
    }
    hits = [];
    asked = [];
    addressLookups = 0;
    duringAddresses = null;
    lines = [];
    clock = T0;
    txt.clear();
    served.clear();
  });

  interface Seeded {
    organizationId: string;
    campaignId: string;
    targetId: string;
    token: string;
    /** Signs a new version of the Rules with the same words. */
    signAgain: () => Promise<void>;
  }

  /**
   * An Organization with `host` verified through DNS, Rules of Engagement that cover it, and a queued Campaign.
   * `record`: what the TXT lookup answers at start (default: this Organization's token). `file`: whether the target
   * serves the well-known file (default: it does not).
   */
  async function seed(
    options: {
      exclusions?: string[];
      record?: "ours" | "other" | "none" | "fails" | "hang";
      file?: boolean;
      window?: RoeWindow;
      intensity?: "passive" | "safe-active";
      campaignIntensity?: "passive" | "safe-active";
      host?: string;
    } = {},
  ): Promise<Seeded> {
    const organizationId = (await createOrganization(api, `DNS start ${++n}`)).organization.id;
    const targetId = newId("tgt");
    const roeId = newId("roe");
    const campaignId = newId("cmp");
    const signer = newId("key");
    const token = generateVerificationToken();
    const host = options.host ?? HOST;
    const name = challengeRecordName(host);
    const record = options.record ?? "ours";
    if (record === "ours") txt.set(name, [["v=spf1 -all"], [dnsChallengeValue(token)]]);
    else if (record === "other") txt.set(name, [[dnsChallengeValue(generateVerificationToken())]]);
    else if (record === "fails") txt.set(name, Object.assign(new Error("server failure"), { code: "ESERVFAIL" }));
    else if (record === "hang") txt.set(name, "hang");
    else txt.delete(name);
    if (options.file === true) served.set(campaignId, token);
    const version = (id: string) => ({
      organizationId,
      id,
      content: {
        scope: [targetId],
        exclusions: options.exclusions ?? [],
        intensity: options.intensity ?? ("safe-active" as const),
        window: options.window ?? ALWAYS,
        contacts: ["s@acme.test"],
      },
      signedBy: signer,
      signedAt: now(),
      contentSha256: "a".repeat(64),
    });
    await api.db.tx({ organizationId }, async (q) => {
      await insertTarget(q, { organizationId, id: targetId, host, token, createdAt: now() });
      await recordCheck(q, targetId, { verified: true, method: "dns" }, now());
      await insertVersion(q, version(roeId));
      await insertCampaign(q, {
        organizationId,
        id: campaignId,
        targetId,
        host,
        roeId,
        roeSha256: "a".repeat(64),
        intensity: options.campaignIntensity ?? "safe-active",
        engine: STAND_IN_ENGINE,
        createdBy: signer,
        createdAt: now(),
      });
    });
    const signAgain = async () => {
      await api.db.tx({ organizationId }, (q) => insertVersion(q, version(newId("roe"))));
    };
    const s = { organizationId, campaignId, targetId, token, signAgain };
    seeded.push(s);
    return s;
  }

  /** A row of the request log, the ownership file's unless `fields` say otherwise. */
  const row = (seq: number, fields: Partial<GateRecord>): GateRecord => ({
    seq,
    method: "GET",
    target: VERIFICATION_FILE_PATH,
    asked: null,
    outcome: "sent",
    reason: null,
    status: null,
    failure: null,
    bytes: 0,
    ms: 0,
    ...fields,
  });

  /** An engine that sends one probe of the stand-in's catalog. */
  const oneProbe: CampaignEngineRunner = async (options) => {
    const exchange = (await options.request({ method: "GET", path: PROBE })) as CampaignExchange;
    options.onCheck({ id: "RW-03", result: exchange.ok ? "clean" : "inconclusive" });
  };

  interface RunnerOptions {
    /** `real`: the scripted stand-in itself, in its worker thread. */
    engine?: CampaignEngineRunner | "real";
    startTimeoutMs?: number;
    port?: number;
    authorize?: Authorize;
  }
  const runner = ({ engine = oneProbe, startTimeoutMs, ...options }: RunnerOptions = {}) =>
    createCampaignRunner({
      db: api.db,
      enabled: true,
      resolver,
      authorize: options.authorize ?? createAuthorize({ db: api.db, now }),
      now,
      logger,
      ...(engine === "real" ? {} : { engine }),
      testing: {
        ca: fixture("ca.pem"),
        port: options.port ?? port,
        allowLoopback: true,
        minSpacingMs: 15,
        requestTimeoutMs: 1000,
        ...(startTimeoutMs === undefined ? {} : { startTimeoutMs }),
      },
    });
  const run = async (options: RunnerOptions = {}) => {
    const started = runner(options);
    await started.start();
    await started.idle();
    await started.stop();
  };
  const read = (s: Seeded) => api.db.tx({ organizationId: s.organizationId }, (q) => findCampaign(q, s.campaignId));
  const log = (s: Seeded) =>
    api.db.tx({ organizationId: s.organizationId }, (q) => listCampaignRequests(q, s.campaignId));
  const audited = async (s: Seeded) =>
    (await api.db.tx({ organizationId: s.organizationId }, (q) => auditEntriesAfter(q, 0, 100))).filter(
      (entry) => entry.target.id === s.campaignId,
    );
  const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

  it("the record holds the token and the host serves no file: the Campaign runs, and the file is never asked for", async () => {
    const s = await seed();
    await run();
    expect(await read(s)).toMatchObject({ status: "completed", end_reason: "checks_complete", requests_sent: 1 });
    // The only request the target saw is the engine's probe.
    expect(hits).toEqual([`GET ${PROBE}`]);
    expect(asked).toEqual([`_airverse-challenge.${HOST}`]);
    const rows = await log(s);
    expect(rows).toMatchObject([{ seq: 1, method: "GET", target: PROBE, outcome: "sent", status: 200 }]);
    expect(rows.some((row) => row.source === "ownership")).toBe(false);
    const entries = await audited(s);
    expect(entries.map((entry) => entry.action)).toEqual(["campaign.start", "campaign.end"]);
    expect(entries[0]?.summary).toContain("the DNS record at _airverse-challenge.shop.acme-shop.io held");
    expect(entries[0]?.summary).not.toContain("file");
    expect(entries[1]?.summary).toContain("1 request sent, 0 refused.");
    // The token is in no audit entry.
    expect(JSON.stringify(entries)).not.toContain(s.token);
  });

  it("starts also when the Rules of Engagement exclude the well-known file's path", async () => {
    const s = await seed({ exclusions: ["/.well-known"] });
    await run();
    expect(await read(s)).toMatchObject({ status: "completed", requests_sent: 1 });
    expect(hits).toEqual([`GET ${PROBE}`]);
  });

  it("the record is gone and the file is served: the start falls back to the file, as before", async () => {
    const s = await seed({ record: "none", file: true });
    await run();
    expect(await read(s)).toMatchObject({ status: "completed", requests_sent: 2 });
    expect(hits).toEqual([`GET ${VERIFICATION_FILE_PATH}`, `GET ${PROBE}`]);
    expect(await log(s)).toMatchObject([
      { seq: 1, target: VERIFICATION_FILE_PATH, outcome: "sent", status: 200 },
      { seq: 2, target: PROBE, outcome: "sent", status: 200 },
    ]);
    const entries = await audited(s);
    expect(entries[0]?.summary).toContain("the ownership file was served from it");
    expect(entries[1]?.summary).toContain("2 requests sent (the ownership check included)");
  });

  it("a record that holds another token proves nothing: without the file the Campaign is refused", async () => {
    const s = await seed({ record: "other" });
    await run();
    expect(await read(s)).toMatchObject({
      status: "refused",
      end_reason: "target_not_verified",
      requests_sent: 1,
      started_at: null,
    });
    // The fallback asked for the file once; no probe was sent.
    expect(hits).toEqual([`GET ${VERIFICATION_FILE_PATH}`]);
  });

  it("no record and no file: refused, target_not_verified", async () => {
    const s = await seed({ record: "none" });
    await run();
    expect(await read(s)).toMatchObject({ status: "refused", end_reason: "target_not_verified" });
    expect(hits).toEqual([`GET ${VERIFICATION_FILE_PATH}`]);
  });

  it("a lookup of ours that fails proves nothing: the start falls back to the file", async () => {
    const withFile = await seed({ record: "fails", file: true });
    await run();
    expect(await read(withFile)).toMatchObject({ status: "completed", requests_sent: 2 });
    hits = [];
    const without = await seed({ record: "fails" });
    await run();
    expect(await read(without)).toMatchObject({ status: "refused", end_reason: "target_not_verified" });
    expect(hits).toEqual([`GET ${VERIFICATION_FILE_PATH}`]);
  });

  it("a lookup that never answers does not hang the start: after its time the start falls back to the file", async () => {
    const s = await seed({ record: "hang", file: true });
    const before = Date.now();
    await run({ startTimeoutMs: 300 });
    expect(Date.now() - before).toBeLessThan(4000);
    expect(await read(s)).toMatchObject({ status: "completed", requests_sent: 2 });
    expect(hits).toEqual([`GET ${VERIFICATION_FILE_PATH}`, `GET ${PROBE}`]);
    // The time of the lookup is its own: the one resolution that follows still had its time.
    expect(addressLookups).toBe(1);
  });

  it("without the record, Rules that exclude the file's path refuse the start before anything is resolved or sent", async () => {
    const s = await seed({ record: "none", file: true, exclusions: ["/.well-known"] });
    await run();
    expect(await read(s)).toMatchObject({
      status: "refused",
      end_reason: "verification_path_excluded",
      requests_sent: 0,
    });
    expect(hits).toEqual([]);
    expect(addressLookups).toBe(0);
  });

  it("a start outside the window is refused before DNS or the target is asked anything", async () => {
    const s = await seed({ window: { days: ["sat"], from: "00:00", to: "01:00" } });
    await run();
    expect(await read(s)).toMatchObject({ status: "refused", end_reason: "outside_window", requests_sent: 0 });
    expect(asked).toEqual([]);
    expect(addressLookups).toBe(0);
    expect(hits).toEqual([]);
  });

  it("a Campaign above the signed intensity is refused at start, whatever the record says", async () => {
    const s = await seed({ intensity: "passive", exclusions: ["/.well-known"] });
    await run();
    expect(await read(s)).toMatchObject({ status: "refused", end_reason: "intensity_exceeds", requests_sent: 0 });
    expect(asked).toEqual([]);
    expect(hits).toEqual([]);
  });

  it("a Target whose last successful check is too old is refused, whatever the record says now", async () => {
    const s = await seed();
    clock = T0 + 27 * 3_600_000;
    await run();
    expect(await read(s)).toMatchObject({ status: "refused", end_reason: "target_not_verified", requests_sent: 0 });
    expect(asked).toEqual([]);
    expect(hits).toEqual([]);
  });

  // With the file's path excluded the fallback would refuse at once: a shutdown must not be read as "no record".
  it.each([
    ["the file's path open", []],
    ["the file's path excluded", ["/.well-known"]],
  ])(
    "a Campaign stopped at shutdown while the record is looked up stays queued, and nothing was sent (%s)",
    async (_name, exclusions) => {
      const s = await seed({ record: "hang", exclusions });
      let engineRuns = 0;
      const started = runner({ engine: async () => void engineRuns++ });
      await started.start();
      const waited = Date.now();
      while (asked.length === 0) {
        if (Date.now() - waited > 5000) throw new Error("timed out");
        await sleep(10);
      }
      // The stop ends the lookup; it does not wait for the lookup's own 5 s.
      const stopping = Date.now();
      await started.stop();
      expect(Date.now() - stopping).toBeLessThan(2500);
      expect(await read(s)).toMatchObject({ status: "queued", end_reason: null, started_at: null });
      expect(await audited(s)).toEqual([]);
      expect(hits).toEqual([]);
      expect(addressLookups).toBe(0);
      expect(engineRuns).toBe(0);
    },
  );

  it("the record is read at every start: another Organization's record does not start this one's Campaign", async () => {
    // Two Organizations claim the same host; the record holds the first one's token only.
    const first = await seed();
    const second = await seed({ record: "none" });
    txt.set(challengeRecordName(HOST), [[dnsChallengeValue(first.token)]]);
    await run();
    expect(await read(first)).toMatchObject({ status: "completed" });
    expect(await read(second)).toMatchObject({ status: "refused", end_reason: "target_not_verified" });
  });

  it("every probe refused by the Rules: the Campaign sent nothing and ends as failed, nothing_sent, never completed", async () => {
    // The Rules exclude every path. The record proves ownership, so the start itself is allowed.
    const s = await seed({ exclusions: ["/"] });
    await run();
    expect(await read(s)).toMatchObject({
      status: "failed",
      end_reason: "nothing_sent",
      requests_sent: 0,
      requests_refused: 1,
    });
    expect(hits).toEqual([]);
    expect(await log(s)).toMatchObject([{ seq: 1, outcome: "refused", reason: "path_excluded" }]);
    const entries = await audited(s);
    expect(entries.map((entry) => entry.action)).toEqual(["campaign.start", "campaign.end"]);
    expect(entries[1]?.summary).toContain("failed (nothing_sent); 0 requests sent, 1 refused.");
    // The log line names the reason that was written, not the one the engine's end had suggested.
    expect(lines).toContain(`campaign ended id=${s.campaignId} status=failed reason=nothing_sent`);
  });

  it("an engine that asks for nothing ends the same way: nothing_sent", async () => {
    const s = await seed();
    await run({ engine: async () => {} });
    expect(await read(s)).toMatchObject({ status: "failed", end_reason: "nothing_sent", requests_sent: 0 });
    expect(hits).toEqual([]);
  });

  describe("a Campaign that no request of was answered is never completed (D-376)", () => {
    // Before slice 50 the ownership file's answer showed that the pinned address speaks HTTPS for the name. With the
    // record as the proof nothing did yet. The scripted stand-in itself; `passive` has one probe, so the five failures
    // of `target_unhealthy` are never reached.
    it("nothing listens at the address: failed, nothing_answered", async () => {
      const closed = createPlainServer();
      await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
      const free = (closed.address() as AddressInfo).port;
      await new Promise<void>((resolve) => closed.close(() => resolve()));
      const s = await seed({ campaignIntensity: "passive" });
      await run({ engine: "real", port: free });
      expect(await read(s)).toMatchObject({ status: "failed", end_reason: "nothing_answered", requests_sent: 1 });
      expect(await log(s)).toMatchObject([{ seq: 1, outcome: "sent", status: null, failure: "connect_failed" }]);
      expect((await audited(s))[1]?.summary).toContain("failed (nothing_answered); 1 request sent, 0 refused.");
    });

    it("the name points at a server with no certificate for it: failed, nothing_answered, and no request reached it", async () => {
      const s = await seed({ campaignIntensity: "passive", host: "elsewhere.acme-other.io" });
      await run({ engine: "real" });
      expect(await read(s)).toMatchObject({ status: "failed", end_reason: "nothing_answered", requests_sent: 1 });
      expect(await log(s)).toMatchObject([{ seq: 1, outcome: "sent", status: null, failure: "tls_failed" }]);
      expect(hits).toEqual([]);
    });

    it("a request that an earlier process left unsettled counts as sent, not as answered", async () => {
      // A process died with the file's request in flight; the next one finds the record, and every probe is refused.
      const s = await seed({ exclusions: ["/api"] });
      await api.db.tx({ organizationId: s.organizationId }, (q) =>
        insertCampaignRequest(q, s.organizationId, s.campaignId, row(1, { outcome: "sending" }), now()),
      );
      await run();
      expect(await read(s)).toMatchObject({ status: "failed", end_reason: "nothing_answered", requests_sent: 1 });
      expect((await audited(s))[1]?.summary).toContain(
        "failed (nothing_answered); 1 request sent (the ownership check included), 1 refused.",
      );
    });
  });

  describe("what changed while the start looked things up is read again when the Campaign is claimed (D-377)", () => {
    const changes: Array<[string, string, (s: Seeded) => Promise<void>]> = [
      ["the Rules were replaced", "rules_replaced", (s) => s.signAgain()],
      [
        "the window closed",
        "outside_window",
        async () => {
          clock = T0 + 2 * 60_000;
        },
      ],
      [
        "the Target lapsed",
        "target_not_verified",
        async (s) => {
          await api.db.tx({ organizationId: s.organizationId }, (q) =>
            recordCheck(q, s.targetId, { verified: false, reason: "dns_no_record" }, now()),
          );
        },
      ],
    ];
    it.each(changes)("%s: refused with %s, never started", async (_name, reason, change) => {
      const s = await seed({ window: { days: ["mon"], from: "10:00", to: "10:01" } });
      duringAddresses = () => change(s);
      await run();
      expect(await read(s)).toMatchObject({
        status: "refused",
        end_reason: reason,
        started_at: null,
        requests_sent: 0,
      });
      // No entry says that every start check passed.
      expect((await audited(s)).map((entry) => entry.action)).toEqual(["campaign.refuse"]);
      expect(hits).toEqual([]);
    });

    it("the Rules were replaced just before the start was authorised: refused before DNS is asked", async () => {
      const s = await seed();
      const authorize = createAuthorize({ db: api.db, now });
      const late: Authorize = Object.assign(
        (organizationId: string, request: Parameters<Authorize>[1]) => authorize(organizationId, request),
        {
          async start(organizationId: string, request: Parameters<Authorize["start"]>[1]) {
            await s.signAgain();
            return authorize.start(organizationId, request);
          },
        },
      );
      await run({ authorize: late });
      expect(await read(s)).toMatchObject({ status: "refused", end_reason: "rules_replaced", started_at: null });
      expect(asked).toEqual([]);
    });
  });

  it("hasOwnershipRequest: only a row that left, and whose source or, without one, whose path is the ownership check's", async () => {
    const cases: Array<[Parameters<typeof row>[1], boolean]> = [
      [{ outcome: "sent", status: 200 }, true],
      [{ outcome: "sending" }, true],
      [{ outcome: "not_sent" }, false],
      [{ outcome: "refused", reason: "path_excluded" }, false],
      [{ outcome: "sent", status: 200, target: PROBE }, false],
      [{ outcome: "sent", status: 200, source: "ownership" }, true],
      [{ outcome: "not_sent", source: "ownership" }, false],
      [{ outcome: "sent", status: 200, source: "literal" }, false],
    ];
    const found: boolean[] = [];
    for (const [fields] of cases) {
      const s = await seed();
      found.push(
        await api.db.tx({ organizationId: s.organizationId }, async (q) => {
          await insertCampaignRequest(q, s.organizationId, s.campaignId, row(1, fields), now());
          return hasOwnershipRequest(q, s.campaignId);
        }),
      );
    }
    expect(found).toEqual(cases.map(([, expected]) => expected));
  });

  it("with the file as the proof, a Campaign whose probes are all refused ends as it did before: completed", async () => {
    // "/api" excludes the probe and leaves the well-known file open.
    const s = await seed({ record: "none", file: true, exclusions: ["/api"] });
    await run();
    expect(await read(s)).toMatchObject({
      status: "completed",
      end_reason: "checks_complete",
      requests_sent: 1,
      requests_refused: 1,
    });
    expect(hits).toEqual([`GET ${VERIFICATION_FILE_PATH}`]);
  });

  it("the stand-in's catalog does not hold the well-known file's path: only the ownership check asks for it", () => {
    // `hasOwnershipRequest` reads a stand-in Campaign's ownership request from its target (D-374).
    expect(standInEngine.probes.map((probe) => probe.path)).not.toContain(VERIFICATION_FILE_PATH);
    expect(standInEngine.probes.some((probe) => probe.path.startsWith("/.well-known/airverse"))).toBe(false);
  });

  describe("authorize.start", () => {
    it("judges the start by the API's clock without a path, and never allows a request", async () => {
      const s = await seed({ exclusions: ["/"] });
      const authorize = createAuthorize({ db: api.db, now });
      const start = { host: HOST, intensity: "safe-active" as const };
      const allowed = await authorize.start(s.organizationId, start);
      expect(allowed).toMatchObject({ allowed: true });
      // Every request is still judged with its own path.
      expect(await authorize(s.organizationId, { ...start, path: PROBE })).toEqual({
        allowed: false,
        reason: "path_excluded",
      });
      expect(await authorize.start(s.organizationId, { ...start, host: "other.acme-shop.io" })).toEqual({
        allowed: false,
        reason: "target_unknown",
      });
      // Another Organization sees none of this one's targets.
      const other = (await createOrganization(api, "DNS start other")).organization.id;
      expect(await authorize.start(other, start)).toEqual({ allowed: false, reason: "target_unknown" });
      // A time the caller supplies is ignored: the clock decides.
      clock = T0 + 27 * 3_600_000;
      expect(
        await authorize.start(s.organizationId, { ...start, at: new Date(T0).toISOString() } as typeof start),
      ).toEqual({ allowed: false, reason: "target_not_verified" });
      clock = T0;
      // A malformed request throws: a caller's bug never becomes a start.
      await expect(authorize.start(s.organizationId, { host: HOST } as unknown as typeof start)).rejects.toThrow(
        TypeError,
      );
      await expect(authorize.start(s.organizationId, { host: "10.0.0.1", intensity: "passive" })).rejects.toThrow(
        TypeError,
      );
    });
  });
});
