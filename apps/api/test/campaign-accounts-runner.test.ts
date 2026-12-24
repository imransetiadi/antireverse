import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import {
  type CampaignAccount,
  campaignAccountsShown,
  challengeRecordName,
  dnsChallengeValue,
  SCANNER_ENGINE,
} from "@antireverse/protocol";
import { generateVerificationToken, newId } from "@antireverse/protocol/server";
import { createReferenceApi } from "@antireverse/range/api";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createCampaignRunner } from "../src/campaign/runner.ts";
import { createAuthorize } from "../src/prove/authorize.ts";
import type { Resolver } from "../src/prove/verify.ts";
import { auditEntriesAfter } from "../src/stores/audit.ts";
import { findCampaign, insertCampaign, listCampaignFindings, listCampaignRequests } from "../src/stores/campaigns.ts";
import { insertVersion } from "../src/stores/rules-of-engagement.ts";
import { insertTarget, recordCheck } from "../src/stores/targets.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 55, D-389: the credentials of a Campaign's test accounts are in the runner's memory from the launch to the end
// and nowhere else. The runner against a real local TLS target (loopback, test CA): the reference API with its users.

const fixture = (name: string) => readFileSync(new URL(`./fixtures/prove-tls/${name}`, import.meta.url), "utf8");
const HOST = "shop.acme-shop.io";
const T0 = Date.parse("2026-12-21T10:00:00.000Z");
const now = () => new Date(T0);

describe("a Campaign with test accounts and the process that runs it", () => {
  let api: TestApi;
  let server: Server;
  let reference = createReferenceApi({ host: HOST, accounts: true });
  let hits: { target: string; authorization: string | undefined }[] = [];
  let txt: string[][] = [];
  let lookups = 0;
  let lines: string[] = [];
  let onHit: (n: number) => void = () => {};
  const logger = { info: (line: string) => void lines.push(line), warn: (line: string) => void lines.push(line) };
  const resolver: Resolver = {
    async txt() {
      lookups++;
      return txt;
    },
    async addresses() {
      lookups++;
      return ["127.0.0.1"];
    },
  };

  beforeAll(async () => {
    api = await makeTestApi({ now });
    server = createServer({ key: fixture("key.pem"), cert: fixture("cert.pem") }, (req, res) => {
      hits.push({ target: String(req.url), authorization: req.headers.authorization });
      reference.listener(req, res);
      onHit(hits.length);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  });
  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await api.close();
  });
  beforeEach(() => {
    reference = createReferenceApi({ host: HOST, accounts: true });
    [hits, lines, lookups, onHit] = [[], [], 0, () => {}];
  });

  const accounts = (): CampaignAccount[] => [
    { header: "authorization", value: reference.credentials.A },
    { header: "authorization", value: reference.credentials.B },
  ];
  let n = 0;
  async function seed(given: readonly CampaignAccount[], closes = "24:00") {
    const organizationId = (await createOrganization(api, `Accounts ${++n}`)).organization.id;
    const [targetId, roeId, campaignId, signer] = [newId("tgt"), newId("roe"), newId("cmp"), newId("key")];
    const token = generateVerificationToken();
    txt = [[dnsChallengeValue(token)]];
    expect(challengeRecordName(HOST)).toContain(HOST);
    await api.db.tx({ organizationId }, async (q) => {
      await insertTarget(q, { organizationId, id: targetId, host: HOST, token, createdAt: now() });
      await recordCheck(q, targetId, { verified: true, method: "dns" }, now());
      await insertVersion(q, {
        organizationId,
        id: roeId,
        content: {
          scope: [targetId],
          exclusions: ["/v1/internal"],
          intensity: "safe-active",
          window: { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: closes },
          contacts: ["s@acme.test"],
          queries: "allowed",
          accounts: "allowed",
        },
        signedBy: signer,
        signedAt: now(),
        contentSha256: "a".repeat(64),
      });
      await insertCampaign(q, {
        organizationId,
        id: campaignId,
        targetId,
        host: HOST,
        roeId,
        roeSha256: "a".repeat(64),
        intensity: "safe-active",
        engine: SCANNER_ENGINE,
        endpoints: [{ path: "/v1/invoices" }],
        accounts: campaignAccountsShown(given),
        createdBy: signer,
        createdAt: now(),
      });
    });
    const inside = <R>(work: Parameters<typeof api.db.tx<R>>[1]) => api.db.tx({ organizationId }, work);
    return {
      organizationId,
      campaignId,
      read: () => inside((q) => findCampaign(q, campaignId)),
      everything: () =>
        inside(async (q) => [
          await findCampaign(q, campaignId),
          await listCampaignRequests(q, campaignId),
          await listCampaignFindings(q, campaignId),
          await auditEntriesAfter(q, 0, 100),
        ]),
    };
  }
  const runner = (clock = now) =>
    createCampaignRunner({
      db: api.db,
      enabled: true,
      resolver,
      authorize: createAuthorize({ db: api.db, now: clock }),
      now: clock,
      logger,
      creates: SCANNER_ENGINE,
      testing: {
        ca: fixture("ca.pem"),
        port: (server.address() as AddressInfo).port,
        allowLoopback: true,
        minSpacingMs: 1,
        requestTimeoutMs: 2000,
      },
    });

  it("sends them to the target and nowhere else, finds what they open, and drops them at the end", async () => {
    const given = accounts();
    const s = await seed(given);
    const started = runner();
    started.hold?.(s.campaignId, given);
    expect(started.holds(s.campaignId)).toBe(true);
    await started.start();
    await started.idle();
    expect(await s.read()).toMatchObject({
      status: "completed",
      end_reason: "checks_complete",
      coverage: { accounts: { given: 2, not_accepted: [], expired: [] } },
    });
    const sent = new Set(hits.map((hit) => hit.authorization));
    for (const { value } of given) expect(sent).toContain(value);
    const kept = JSON.stringify(await s.everything());
    expect(kept).toContain("object_access_crossed");
    for (const { value } of given) {
      const token = value.split(" ")[1] as string;
      expect(kept).not.toContain(token);
      expect(lines.join("\n")).not.toContain(token);
    }
    expect(started.holds(s.campaignId)).toBe(false);
    await started.stop();
  });

  it("a signed window that closes while it runs ends it in order, before the first request outside (D-458)", async () => {
    const given = accounts();
    const s = await seed(given, "10:01");
    // A second for each request.
    const started = runner(() => new Date(T0 + hits.length * 1000));
    started.hold?.(s.campaignId, given);
    await started.start();
    await started.idle();
    await started.stop();
    expect(await s.read()).toMatchObject({ status: "completed", end_reason: "checks_complete" });
    expect(hits.length).toBeGreaterThan(40);
    expect(hits.length).toBeLessThan(60);
  });

  it("another process has lost them: refused with its own reason, before anything is looked up or sent", async () => {
    const s = await seed(accounts());
    const other = runner();
    await other.start();
    await other.idle();
    await other.stop();
    expect(await s.read()).toMatchObject({ status: "refused", end_reason: "credentials_lost", requests_sent: 0 });
    expect([hits, lookups]).toEqual([[], 0]);
  });

  it("a stop drops them, whether the Campaign was queued or running", async () => {
    const given = accounts();
    const queued = await seed(given);
    const first = runner();
    first.hold?.(queued.campaignId, given);
    await first.abort(queued.campaignId, "owner_stop");
    expect(first.holds(queued.campaignId)).toBe(false);
    await first.cut(queued.organizationId, "deletion_pending");

    const running = await seed(given);
    const second = runner();
    second.hold?.(running.campaignId, given);
    const seen = new Promise<void>((resolve) => {
      onHit = (count) => {
        if (count === 12) resolve();
      };
    });
    await second.start();
    await seen;
    await second.abort(running.campaignId, "owner_stop");
    expect(await running.read()).toMatchObject({ status: "stopped", end_reason: "owner_stop" });
    expect(second.holds(running.campaignId)).toBe(false);
    const after = hits.length;
    await second.stop();
    expect(hits.length).toBe(after);
  });

  it("a shutdown and a launch that was not stored drop them too", async () => {
    const started = runner();
    started.hold?.("cmp_a", accounts());
    started.release?.("cmp_a");
    expect(started.holds("cmp_a")).toBe(false);
    started.hold?.("cmp_b", accounts());
    await started.stop();
    expect(started.holds("cmp_b")).toBe(false);
    started.hold?.("cmp_c", accounts());
    expect(started.holds("cmp_c")).toBe(false);
  });
});
