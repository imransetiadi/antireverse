// @vitest-environment node
import {
  AUDIT_REASON_HEADER,
  EXAMPLE_APP_GUARD_SWITCH,
  EXAMPLE_APP_SAFE_MODE,
  EXAMPLE_GLOBAL_GUARD_SWITCH,
  EXAMPLE_GLOBAL_SAFE_MODE,
  EXAMPLE_OPS_AUDIT_ENTRY,
  encodeAuditReason,
} from "@antireverse/protocol";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  ConflictError,
  getOpsGuard,
  getOpsSafeMode,
  getSwitches,
  listOpsAudit,
  setAppSafeMode,
  setGlobalGuard,
  setGlobalSafeMode,
  setGuardSwitch,
  verifyOpsAudit,
} from "@/lib/api.ts";
import { OPS_TOKEN } from "./helpers/slo.ts";

// Slice 18i, step F: the Console's client for the kill switches — the tenant's `GET /v1/switches`, App safe mode and
// the App's Guard switch (admin key, reason in the header), and the operator's global switches and chain (operator
// token, reason in the body).

const API = "http://api.test:9999";
const KEY = "ar_admin_0123456789abcdef0123456789abcdef";
const APP = EXAMPLE_APP_SAFE_MODE.app_id;
const fetchMock = vi.fn<typeof fetch>();
const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const sent = (index = 0): { url: string; init: RequestInit; headers: Headers; body: unknown } => {
  const [url, init] = fetchMock.mock.calls[index] ?? [];
  const request = init as RequestInit;
  return {
    url: String(url),
    init: request,
    headers: new Headers(request.headers),
    body: request.body === undefined ? undefined : JSON.parse(String(request.body)),
  };
};

const switches = {
  safe_mode: { global: EXAMPLE_GLOBAL_SAFE_MODE, app_environments: [EXAMPLE_APP_SAFE_MODE] },
  guard: { global: null, apps: [EXAMPLE_APP_GUARD_SWITCH] },
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("AR_API_URL", API);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("api client — the tenant's switches", () => {
  it("reads GET /v1/switches with the admin key", async () => {
    fetchMock.mockResolvedValueOnce(json(200, switches));
    expect(await getSwitches(KEY)).toEqual(switches);
    const { url, init, headers } = sent();
    expect(url).toBe(`${API}/v1/switches`);
    expect(init.method).toBe("GET");
    expect(headers.get("authorization")).toBe(`Bearer ${KEY}`);
  });

  it("refuses an answer outside the contract", async () => {
    fetchMock.mockResolvedValueOnce(json(200, { safe_mode: { global: null } }));
    await expect(getSwitches(KEY)).rejects.toMatchObject({ status: 502 });
  });

  it("throws and lifts App safe mode with PUT, the reason in the header", async () => {
    fetchMock.mockResolvedValueOnce(
      json(200, { app_id: APP, environment: "production", safe_mode: EXAMPLE_APP_SAFE_MODE }),
    );
    const answer = await setAppSafeMode(KEY, APP, "production", true, "Rule blocks real users");
    expect(answer.safe_mode).toEqual(EXAMPLE_APP_SAFE_MODE);
    const { url, init, headers, body } = sent();
    expect(url).toBe(`${API}/v1/apps/${APP}/environments/production/safe-mode`);
    expect(init.method).toBe("PUT");
    expect(body).toEqual({ on: true });
    expect(headers.get(AUDIT_REASON_HEADER)).toBe(encodeAuditReason("Rule blocks real users"));

    fetchMock.mockResolvedValueOnce(json(200, { app_id: APP, environment: "staging", safe_mode: null }));
    expect((await setAppSafeMode(KEY, APP, "staging", false, "Fixed")).safe_mode).toBeNull();
    expect(sent(1).body).toEqual({ on: false });
  });

  it("names the operator's hold as a conflict", async () => {
    fetchMock.mockResolvedValueOnce(
      json(409, {
        type: "https://antireverse.dev/problems/conflict",
        title: "Conflict",
        status: 409,
        reason: "safe-mode-held-by-operator",
      }),
    );
    const refused = await setAppSafeMode(KEY, APP, "production", false, "Lift").catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(ConflictError);
    expect((refused as ConflictError).reason).toBe("safe-mode-held-by-operator");
  });

  it("sets the App's Guard switch with PUT, the reason in the header", async () => {
    fetchMock.mockResolvedValueOnce(json(200, { app_id: APP, guard_switch: EXAMPLE_APP_GUARD_SWITCH }));
    expect((await setGuardSwitch(KEY, APP, "off", "Checkout breaks")).guard_switch).toEqual(EXAMPLE_APP_GUARD_SWITCH);
    const { url, init, headers, body } = sent();
    expect(url).toBe(`${API}/v1/apps/${APP}/guard-switch`);
    expect(init.method).toBe("PUT");
    expect(body).toEqual({ level: "off" });
    expect(headers.get(AUDIT_REASON_HEADER)).toBe(encodeAuditReason("Checkout breaks"));
  });
});

describe("api client — the operator's switches and chain", () => {
  it("reads and changes global safe mode, the reason in the body", async () => {
    const state = { safe_mode: EXAMPLE_GLOBAL_SAFE_MODE, fanout_pending: 2, fanout_failures: 0 };
    fetchMock.mockResolvedValueOnce(json(200, state));
    expect(await getOpsSafeMode(OPS_TOKEN)).toEqual(state);
    expect(sent().url).toBe(`${API}/v1/ops/safe-mode`);
    expect(sent().headers.get("authorization")).toBe(`Bearer ${OPS_TOKEN}`);

    fetchMock.mockResolvedValueOnce(json(200, state));
    await setGlobalSafeMode(OPS_TOKEN, true, "Release 7");
    expect(sent(1).url).toBe(`${API}/v1/ops/safe-mode/enable`);
    expect(sent(1).init.method).toBe("POST");
    expect(sent(1).body).toEqual({ reason: "Release 7" });

    fetchMock.mockResolvedValueOnce(json(200, { ...state, safe_mode: null }));
    await setGlobalSafeMode(OPS_TOKEN, false, "Rolled back");
    expect(sent(2).url).toBe(`${API}/v1/ops/safe-mode/disable`);
  });

  it("reads and changes the global Guard switch", async () => {
    const state = { guard: EXAMPLE_GLOBAL_GUARD_SWITCH, fanout_pending: 0, fanout_failures: 0 };
    fetchMock.mockResolvedValueOnce(json(200, state));
    expect(await getOpsGuard(OPS_TOKEN)).toEqual(state);
    expect(sent().url).toBe(`${API}/v1/ops/guard`);

    fetchMock.mockResolvedValueOnce(json(200, state));
    await setGlobalGuard(OPS_TOKEN, "integrity_off", "Slow phones");
    expect(sent(1).url).toBe(`${API}/v1/ops/guard`);
    expect(sent(1).init.method).toBe("POST");
    expect(sent(1).body).toEqual({ level: "integrity_off", reason: "Slow phones" });
  });

  it("lists the operator chain, with a cursor, and verifies it", async () => {
    const page = { entries: [EXAMPLE_OPS_AUDIT_ENTRY], next_cursor: null };
    fetchMock.mockResolvedValueOnce(json(200, page));
    expect(await listOpsAudit(OPS_TOKEN)).toEqual(page);
    expect(sent().url).toBe(`${API}/v1/ops/audit?limit=20`);

    fetchMock.mockResolvedValueOnce(json(200, page));
    await listOpsAudit(OPS_TOKEN, "abc");
    expect(sent(1).url).toBe(`${API}/v1/ops/audit?limit=20&cursor=abc`);

    const verified = {
      verify: { valid: true, entries: 1, last_seq: 1, first_broken_seq: null },
      head: { seq: 1, hash: EXAMPLE_OPS_AUDIT_ENTRY.hash, at: EXAMPLE_OPS_AUDIT_ENTRY.at },
    };
    fetchMock.mockResolvedValueOnce(json(200, verified));
    expect(await verifyOpsAudit(OPS_TOKEN)).toEqual(verified);
    expect(sent(2).url).toBe(`${API}/v1/ops/audit/verify`);
  });

  it("keeps the token out of every error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError(`fetch failed for Bearer ${OPS_TOKEN}`));
    const down = await getOpsSafeMode(OPS_TOKEN).catch((error: unknown) => error);
    expect(down).toBeInstanceOf(ApiError);
    expect((down as Error).message).not.toContain(OPS_TOKEN);
  });
});
