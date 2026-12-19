import {
  AUTH_LIMITS,
  ListAuditResponseSchema,
  ORGANIZATION_HEADER,
  RevokeOthersResponseSchema,
  RotateSessionResponseSchema,
  SessionResponseSchema,
  SessionsResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 24d: a member lists and ends their own sessions, and replaces the token of the session in use (SC-IAM-05).

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-19T09:00:00.000Z");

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

describe("a member's sessions (slice 24d)", () => {
  let api: TestApi;
  let clock = T0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; sessionId: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    const listed = SessionsResponseSchema.parse(
      await (await api.app.request("/v1/me/sessions", { headers: bearer(body.session.token) })).json(),
    );
    return { token: body.session.token, sessionId: listed.sessions.find((s) => s.current)?.id ?? "" };
  }

  const list = async (token: string) =>
    SessionsResponseSchema.parse(await (await api.app.request("/v1/me/sessions", { headers: bearer(token) })).json())
      .sessions;

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(clock),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("lists the live sessions of the person, marks the one asking, and shows no token", async () => {
    const first = await signIn("s-a@example.com");
    const second = await signIn("s-a@example.com");
    const other = await signIn("s-other@example.com");
    const seen = await list(first.token);
    expect(seen.map((s) => s.id).sort()).toEqual([first.sessionId, second.sessionId].sort());
    expect(seen.find((s) => s.id === first.sessionId)?.current).toBe(true);
    expect(seen.find((s) => s.id === second.sessionId)?.current).toBe(false);
    expect(JSON.stringify(seen)).not.toContain("ars_");
    expect((await list(other.token)).map((s) => s.id)).toEqual([other.sessionId]);
    await expectProblem(await api.app.request("/v1/me/sessions"), 401);
  });

  it("ends one session of the person, never another person's", async () => {
    const first = await signIn("s-b@example.com");
    const second = await signIn("s-b@example.com");
    const stranger = await signIn("s-b-other@example.com");
    const foreign = await api.app.request(`/v1/me/sessions/${stranger.sessionId}`, {
      method: "DELETE",
      headers: bearer(first.token),
    });
    await expectProblem(foreign, 404);
    expect((await api.app.request("/v1/me", { headers: bearer(stranger.token) })).status).toBe(200);
    const ended = await api.app.request(`/v1/me/sessions/${second.sessionId}`, {
      method: "DELETE",
      headers: bearer(first.token),
    });
    expect(ended.status).toBe(204);
    expect((await api.app.request("/v1/me", { headers: bearer(second.token) })).status).toBe(401);
    expect((await list(first.token)).map((s) => s.id)).toEqual([first.sessionId]);
    await expectProblem(
      await api.app.request(`/v1/me/sessions/${second.sessionId}`, { method: "DELETE", headers: bearer(first.token) }),
      404,
    );
    await expectProblem(
      await api.app.request("/v1/me/sessions/nope", { method: "DELETE", headers: bearer(first.token) }),
      404,
    );
  });

  it("ends every other session and keeps the one asking", async () => {
    const keep = await signIn("s-c@example.com");
    const a = await signIn("s-c@example.com");
    const b = await signIn("s-c@example.com");
    const res = await api.app.request("/v1/me/sessions/revoke-others", json({}, bearer(keep.token)));
    expect(RevokeOthersResponseSchema.parse(await res.json()).revoked).toBe(2);
    expect((await api.app.request("/v1/me", { headers: bearer(a.token) })).status).toBe(401);
    expect((await api.app.request("/v1/me", { headers: bearer(b.token) })).status).toBe(401);
    expect((await api.app.request("/v1/me", { headers: bearer(keep.token) })).status).toBe(200);
  });

  it("replaces the token of the session in use: the old one dies, the new one works, the expiry stays", async () => {
    const who = await signIn("s-d@example.com");
    const before = (await list(who.token))[0];
    clock += 60_000;
    const res = await api.app.request("/v1/me/session/rotate", json({}, bearer(who.token)));
    expect(res.status).toBe(200);
    const rotated = RotateSessionResponseSchema.parse(await res.json()).session;
    expect(rotated.token).not.toBe(who.token);
    expect(Date.parse(rotated.expires_at)).toBe(Date.parse(before?.expires_at ?? ""));
    expect((await api.app.request("/v1/me", { headers: bearer(who.token) })).status).toBe(401);
    expect((await api.app.request("/v1/me", { headers: bearer(rotated.token) })).status).toBe(200);
    expect((await list(rotated.token)).map((s) => s.id)).toEqual([who.sessionId]);
  });

  it("keeps the step-up of a session across a rotation", async () => {
    const email = "s-e@example.com";
    const who = await signIn(email);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(who.token)));
    const org = ((await made.json()) as { organization: { id: string } }).organization.id;
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(who.token)));
    await api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(who.token)));
    const rotated = RotateSessionResponseSchema.parse(
      await (await api.app.request("/v1/me/session/rotate", json({}, bearer(who.token)))).json(),
    ).session;
    // A step-up-gated act (the deletion request) is not refused for want of a step-up on the new token.
    const res = await api.app.request("/v1/members", {
      headers: { ...bearer(rotated.token), [ORGANIZATION_HEADER]: org },
    });
    expect(res.status).toBe(200);
    const gated = await api.app.request(
      "/v1/keys",
      json({ name: "ci" }, { ...bearer(rotated.token), [ORGANIZATION_HEADER]: org }),
    );
    expect(gated.status).toBe(201);
  });

  it("does not list or accept a session idle past the limit", async () => {
    const who = await signIn("s-f@example.com");
    clock += (AUTH_LIMITS.sessionIdleSeconds + 1) * 1000;
    await expectProblem(await api.app.request("/v1/me/sessions", { headers: bearer(who.token) }), 401);
  });

  it("writes the changes into the audit chain of the person's Organization, by the user, without a token", async () => {
    const email = "s-g@example.com";
    const first = await signIn(email);
    const second = await signIn(email);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Audit Co" }, bearer(first.token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    await api.app.request(`/v1/me/sessions/${second.sessionId}`, { method: "DELETE", headers: bearer(first.token) });
    await api.app.request("/v1/me/session/rotate", json({}, bearer(first.token)));
    const audit = ListAuditResponseSchema.parse(
      await (await api.app.request("/v1/audit", { headers: bearer(body.admin_key.key) })).json(),
    );
    const actions = audit.entries.map((entry) => entry.action);
    expect(actions).toContain("session.revoke");
    expect(actions).toContain("session.rotate");
    expect(JSON.stringify(audit)).not.toContain("ars_");
    expect(audit.entries.find((e) => e.action === "session.revoke")?.actor.kind).toBe("user");
  });

  it("ends the session even if the audit write fails afterwards (slice 24h)", async () => {
    const email = "s-i@example.com";
    const first = await signIn(email);
    const second = await signIn(email);
    const third = await signIn(email);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Fault Co" }, bearer(first.token)));
    const body = (await made.json()) as { admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    const real = api.db.tx.bind(api.db);
    // The audit write is the only transaction the session routes open: it fails.
    const spy = vi.spyOn(api.db, "tx").mockImplementation((async (scope: unknown, work: unknown) => {
      if (typeof scope === "object" && scope !== null && "organizationId" in scope) throw new Error("audit down");
      return real(scope as never, work as never);
    }) as never);
    try {
      const ended = await api.app.request(`/v1/me/sessions/${second.sessionId}`, {
        method: "DELETE",
        headers: bearer(first.token),
      });
      expect(ended.status).toBe(204);
      const others = await api.app.request("/v1/me/sessions/revoke-others", json({}, bearer(first.token)));
      expect(others.status).toBe(200);
      expect(RevokeOthersResponseSchema.parse(await others.json()).revoked).toBe(1);
    } finally {
      spy.mockRestore();
    }
    await expectProblem(await api.app.request("/v1/me/sessions", { headers: bearer(second.token) }), 401);
    await expectProblem(await api.app.request("/v1/me/sessions", { headers: bearer(third.token) }), 401);
  });

  it("lets one of two rotations with the same token win, and the winner's token works", async () => {
    const who = await signIn("s-h@example.com");
    const results = await Promise.all([
      api.app.request("/v1/me/session/rotate", json({}, bearer(who.token))),
      api.app.request("/v1/me/session/rotate", json({}, bearer(who.token))),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    const winner = results.find((r) => r.status === 200) as Response;
    const token = RotateSessionResponseSchema.parse(await winner.json()).session.token;
    expect((await api.app.request("/v1/me", { headers: bearer(token) })).status).toBe(200);
  });
});
