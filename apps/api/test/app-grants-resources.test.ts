import { MeResponseSchema, ORGANIZATION_HEADER, SessionResponseSchema } from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi } from "./helpers.ts";

// Slice 26c: a Member's grants also open the read routes of Incidents, Findings and Containments, filtered to the
// granted Apps. Writes and the Organization-level resources stay closed to a Member.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-20T09:00:00.000Z");

function recordingSink(): CodeSink & { codeFor(address: string): string } {
  const mailed: { address: string; code: string }[] = [];
  return {
    send(address, code) {
      mailed.push({ address, code });
    },
    codeFor(address) {
      const last = mailed.filter((mail) => mail.address === address).at(-1);
      if (last === undefined) throw new Error(`No code was mailed to ${address}.`);
      return last.code;
    },
  };
}

const patch = (body: unknown, headers: Record<string, string>): RequestInit => ({
  ...json(body, headers),
  method: "PATCH",
});

const as = (token: string, organizationId: string): Record<string, string> => ({
  ...bearer(token),
  [ORGANIZATION_HEADER]: organizationId,
});

describe("App-keyed resources for a Member (slice 26c)", () => {
  let api: TestApi;
  let n = 0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string; email: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    return { token: body.session.token, userId: body.user.id, email };
  }

  async function stepUp(who: { token: string; email: string }): Promise<void> {
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(who.token)));
    const done = await api.app.request(
      "/v1/me/step-up/code",
      json({ code: sink.codeFor(who.email) }, bearer(who.token)),
    );
    expect(done.status).toBe(204);
  }

  /** An Organization with its Owner (stepped up) and two Apps, A and B. */
  async function world() {
    n += 1;
    const owner = await signIn(`g${n}-owner@example.com`);
    await stepUp(owner);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(owner.token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    const org = body.organization.id;
    const a = (await createAppFor(api, body.admin_key.key, { name: "Alpha" })).app.id;
    const b = (await createAppFor(api, body.admin_key.key, { name: "Beta" })).app.id;
    return { owner, org, a, b, adminKey: body.admin_key.key };
  }

  async function join(w: { org: string; owner: { token: string } }, label: string, role: string) {
    n += 1;
    const email = `g${n}-${label}@example.com`;
    await api.app.request("/v1/members/invitations", json({ email, role }, as(w.owner.token, w.org)));
    const session = await signIn(email);
    const me = MeResponseSchema.parse(
      await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
    );
    const invitation = me.invitations.find((item) => item.organization.id === w.org);
    await api.app.request(`/v1/me/invitations/${invitation?.id}/accept`, json({}, bearer(session.token)));
    return session;
  }

  async function scopedMember(w: Awaited<ReturnType<typeof world>>, label = "scoped") {
    const member = await join(w, label, "viewer");
    const res = await api.app.request(
      `/v1/members/${member.userId}`,
      patch({ role: "member" }, as(w.owner.token, w.org)),
    );
    expect(res.status).toBe(200);
    return member;
  }
  const grant = (w: { org: string; owner: { token: string } }, userId: string, appId: string, role: unknown) =>
    api.app.request(`/v1/members/${userId}/apps/${appId}`, put({ role }, as(w.owner.token, w.org)));
  const get = (token: string, org: string, path: string) => api.app.request(path, { headers: as(token, org) });

  /** One Incident, one Finding and one Containment on each of the Organization's two Apps, inserted directly. */
  async function seed(w: Awaited<ReturnType<typeof world>>) {
    const at = new Date(T0);
    const out: Record<string, { incident: string; finding: string; containment: string }> = {};
    const advisory = `GHSA-26c-${newId("app").slice(4, 12)}`;
    await api.db.owner((q) =>
      q.query(
        `INSERT INTO advisories (id, summary, severity, affected, published, modified)
         VALUES ($1, 'Seeded', 'high', $2, $3, $3)`,
        [advisory, JSON.stringify([{ package: "p26c", ranges: [{ introduced: "0", fixed: "2.0.0" }] }]), at],
      ),
    );
    await api.db.tx({ organizationId: w.org }, async (q) => {
      for (const [label, appId] of [
        ["a", w.a],
        ["b", w.b],
      ] as const) {
        const ids = { incident: newId("inc"), finding: newId("fnd"), containment: newId("cnt") };
        out[label] = ids;
        await q.query(
          `INSERT INTO incidents (id, organization_id, app_id, environment, rule, severity, title, status, ip_prefix,
             first_seen, last_seen, detection_count, created_at, updated_at)
           VALUES ($1, $2, $3, 'production', 'blocked-burst', 'high', 'Burst', 'open', '203.0.113.0/24', $4, $4, 1, $4, $4)`,
          [ids.incident, w.org, appId, at],
        );
        await q.query(
          `INSERT INTO findings (id, organization_id, app_id, environment, source, package, version, dev, advisory_id,
             severity, fixed_versions, status, first_seen, last_seen, updated_at)
           VALUES ($1, $2, $3, 'production', 'runtime', 'p26c', '1.0.0', false, $4, 'high', ARRAY['2.0.0'], 'open', $5, $5, $5)`,
          [ids.finding, w.org, appId, advisory, at],
        );
        await q.query(
          `INSERT INTO containments (organization_id, id, app_id, environment, target_kind, ip_prefix, created_at,
             expires_at, created_by)
           VALUES ($1, $2, $3, 'production', 'prefix', '198.51.100.0/24', $4, $5, $6)`,
          [w.org, ids.containment, appId, at, new Date(T0 + 86_400_000), newId("key")],
        );
      }
    });
    return out as Record<"a" | "b", { incident: string; finding: string; containment: string }>;
  }

  const idsOf = async (res: Response, key: string): Promise<string[]> =>
    ((await res.json()) as Record<string, { id: string }[]>)[key]?.map((item) => item.id) ?? [];

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(T0),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("lists only the granted Apps' Incidents, Findings and Containments, and refuses another App's detail", async () => {
    const w = await world();
    const seeded = await seed(w);
    const member = await scopedMember(w);
    // No grant: the routes are refused outright.
    for (const path of ["/v1/incidents", "/v1/findings", "/v1/containments"])
      await expectProblem(await get(member.token, w.org, path), 403);
    expect((await grant(w, member.userId, w.a, "viewer")).status).toBe(200);

    expect(await idsOf(await get(member.token, w.org, "/v1/incidents"), "incidents")).toEqual([seeded.a.incident]);
    expect(await idsOf(await get(member.token, w.org, "/v1/findings"), "findings")).toEqual([seeded.a.finding]);
    expect(await idsOf(await get(member.token, w.org, "/v1/containments"), "containments")).toEqual([
      seeded.a.containment,
    ]);
    // Asking for the other App's rows by the filter returns nothing, not its rows.
    for (const [path, key] of [
      [`/v1/incidents?app_id=${w.b}`, "incidents"],
      [`/v1/findings?app_id=${w.b}`, "findings"],
      [`/v1/containments?app_id=${w.b}`, "containments"],
    ] as const)
      expect(await idsOf(await get(member.token, w.org, path), key)).toEqual([]);
    // Detail: the granted App's row reads, the other App's row is not found (the same as a row that does not exist).
    expect((await get(member.token, w.org, `/v1/incidents/${seeded.a.incident}`)).status).toBe(200);
    expect((await get(member.token, w.org, `/v1/findings/${seeded.a.finding}`)).status).toBe(200);
    await expectProblem(await get(member.token, w.org, `/v1/incidents/${seeded.b.incident}`), 404);
    await expectProblem(await get(member.token, w.org, `/v1/findings/${seeded.b.finding}`), 404);

    // A second grant widens the view; an Owner still sees both Apps.
    expect((await grant(w, member.userId, w.b, "viewer")).status).toBe(200);
    expect((await idsOf(await get(member.token, w.org, "/v1/incidents"), "incidents")).sort()).toEqual(
      [seeded.a.incident, seeded.b.incident].sort(),
    );
    expect((await idsOf(await get(w.owner.token, w.org, "/v1/incidents"), "incidents")).length).toBe(2);
  });

  it("keeps ignoring a Finding, blocking, and the Organization-level resources closed to a Member, whatever the grant", async () => {
    const w = await world();
    const seeded = await seed(w);
    const member = await scopedMember(w);
    expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
    const closed: [string, string][] = [
      ["POST", `/v1/findings/${seeded.a.finding}/ignore`],
      ["POST", `/v1/incidents/${seeded.a.incident}/containments`],
      ["GET", "/v1/campaigns"],
      ["GET", "/v1/alert-channels"],
      ["GET", "/v1/allowlist"],
    ];
    for (const [method, path] of closed) {
      const res = await api.app.request(path, { method, headers: as(member.token, w.org) });
      expect(res.status, `${method} ${path}`).toBe(403);
    }
  });

  it("ends the view when the grant is revoked", async () => {
    const w = await world();
    const seeded = await seed(w);
    const member = await scopedMember(w);
    await grant(w, member.userId, w.a, "viewer");
    expect((await get(member.token, w.org, `/v1/incidents/${seeded.a.incident}`)).status).toBe(200);
    const res = await api.app.request(`/v1/members/${member.userId}/apps/${w.a}`, {
      method: "DELETE",
      headers: as(w.owner.token, w.org),
    });
    expect(res.status).toBe(204);
    await expectProblem(await get(member.token, w.org, "/v1/incidents"), 403);
  });

  // Slice 26e: the three writes Imran approved (acknowledge an Incident, reopen a Finding, lift a Containment) open to a
  // Member with an admin grant on the resource's own App.
  const send = (token: string, org: string, method: string, path: string, body: unknown = {}) =>
    api.app.request(path, { ...json(body, as(token, org)), method });

  it("lets a Member with an admin grant act on that App's Incident, Finding and Containment, and on nothing else", async () => {
    const w = await world();
    const seeded = await seed(w);
    const member = await scopedMember(w);
    await stepUp(member);
    expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
    expect((await grant(w, member.userId, w.b, "viewer")).status).toBe(200);

    const ack = await send(member.token, w.org, "PATCH", `/v1/incidents/${seeded.a.incident}`, {
      status: "acknowledged",
    });
    expect(ack.status).toBe(200);
    expect((await send(member.token, w.org, "POST", `/v1/findings/${seeded.a.finding}/reopen`)).status).toBe(200);
    expect((await send(member.token, w.org, "POST", `/v1/containments/${seeded.a.containment}/lift`)).status).toBe(200);

    // The App where the Member only reads: visible, so 403.
    await expectProblem(
      await send(member.token, w.org, "PATCH", `/v1/incidents/${seeded.b.incident}`, { status: "acknowledged" }),
      403,
    );
    await expectProblem(await send(member.token, w.org, "POST", `/v1/findings/${seeded.b.finding}/reopen`), 403);
    await expectProblem(await send(member.token, w.org, "POST", `/v1/containments/${seeded.b.containment}/lift`), 403);
  });

  it("answers 404 for another App's rows, and 403 to a Member whose grants are all viewer", async () => {
    const w = await world();
    const seeded = await seed(w);
    const member = await scopedMember(w);
    await stepUp(member);
    expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
    // No grant on B: its rows do not exist for this Member.
    await expectProblem(
      await send(member.token, w.org, "PATCH", `/v1/incidents/${seeded.b.incident}`, { status: "acknowledged" }),
      404,
    );
    await expectProblem(await send(member.token, w.org, "POST", `/v1/findings/${seeded.b.finding}/reopen`), 404);
    await expectProblem(await send(member.token, w.org, "POST", `/v1/containments/${seeded.b.containment}/lift`), 404);
    // Only viewer grants: refused before any row is looked at.
    expect((await grant(w, member.userId, w.a, "viewer")).status).toBe(200);
    await expectProblem(
      await send(member.token, w.org, "PATCH", `/v1/incidents/${seeded.a.incident}`, { status: "acknowledged" }),
      403,
    );
  });
});
