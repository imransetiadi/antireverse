import { networkInterfaces } from "node:os";
import { CLIENT_ADDRESS_HEADER, parseTrustedProxies, SessionResponseSchema } from "@antireverse/protocol";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import type { BeaconRecorder } from "../src/detect/beacon.ts";
import { ATTEST_PER_PREFIX_PER_MINUTE } from "../src/routes/attest.ts";
import { startApi } from "../src/server.ts";
import { bearer, captureLogger, createAppFor, createOrganization, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 61: behind a proxy, or in containers, a request comes from a machine that is not the visitor. `trustedProxies`
// (AR_TRUSTED_PROXIES) names the machines whose word about the visitor is believed: every limit by network counts the
// network where the request began.

vi.mock("node:os", async (original) => {
  const os = await original<typeof import("node:os")>();
  return { ...os, networkInterfaces: vi.fn(os.networkInterfaces) };
});
vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const T0 = Date.parse("2026-12-24T09:00:00.000Z");
/** The Compose network as the package trusts it, and a CDN that the operator named. */
const TRUSTED = parseTrustedProxies("attached, 203.0.113.0/24", { eth0: [{ cidr: "172.18.0.3/16" }] });
/** In that network the Console, and the host, through which the public's requests come. */
const CONSOLE = "172.18.0.4";
const HOST = "172.18.0.1";
const XFF = "x-forwarded-for";

function mailbox(): CodeSink & { codeFor(address: string): string } {
  const codes = new Map<string, string>();
  return {
    send: (address, code) => void codes.set(address, code),
    codeFor: (address) => codes.get(address) ?? "",
  };
}

describe("where a request began (slice 61)", () => {
  let api: TestApi;
  let peer: string | undefined;
  let clock = T0;
  let user = 0;
  const reported: (string | undefined)[] = [];
  const sink = mailbox();
  const beacon = { report: ({ address }: { address?: string | undefined }) => void reported.push(address) };

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(clock),
      clientAddress: () => peer,
      trustedProxies: TRUSTED,
      beacon: beacon as unknown as BeaconRecorder,
      signIn: { sink, codesPerDay: 1_000, codesPerClientPerDay: 2, codesPerAddressPerDay: 100 },
      webauthn: { rpId: "console.example.com", origin: "https://console.example.com", rpName: "Airverse" },
    });
  });
  afterAll(async () => {
    await api.close();
  });
  beforeEach(() => {
    // Each test on a day of its own: the limits count a day back.
    clock += 2 * 86_400_000;
    peer = HOST;
  });

  /** A sign-in code asked for by a new person: 202, or 429 once the network has had its two. */
  const askCode = async (headers: Record<string, string>): Promise<number> => {
    user += 1;
    return (await api.app.request("/v1/auth/email/start", json({ email: `u${user}@example.com` }, headers))).status;
  };
  /** Whether three requests, each with its own headers, are counted as one network. */
  const counted = async (...asked: Record<string, string>[]): Promise<number[]> => {
    const statuses: number[] = [];
    for (const headers of asked) statuses.push(await askCode(headers));
    return statuses;
  };
  const visitor = (address: string) => ({ [CLIENT_ADDRESS_HEADER]: address });
  const through = (header: string, more: Record<string, string> = {}) => ({ [XFF]: header, ...more });

  it("counts the visitors apart that a Console in another container speaks for", async () => {
    peer = CONSOLE;
    expect(
      await counted(visitor("198.51.100.7"), visitor("198.51.100.8"), visitor("198.51.100.9"), visitor("192.0.2.1")),
    ).toEqual([202, 202, 429, 202]);
  });

  it("counts by the address the proxy wrote, not by what the visitor sent", async () => {
    expect(
      await counted(
        through("1.1.1.1, 198.51.100.7"),
        through("2.2.2.2, 198.51.100.7", visitor("3.3.3.3")),
        through("4.4.4.4, 198.51.100.7", visitor("5.5.5.5")),
      ),
    ).toEqual([202, 202, 429]);
  });

  it("believes nothing of a visitor that a proxy in a container sees as the Docker host", async () => {
    // Over IPv6, or with rootless Docker, Docker's own proxy hands the connection on as the network's gateway. What
    // stands before that entry the visitor wrote (the review of slice 61).
    expect(
      await counted(through(`1.1.1.1, ${HOST}`), through(`2.2.2.2, ${HOST}`), through(HOST, visitor("3.3.3.3"))),
    ).toEqual([202, 202, 429]);
  });

  it("walks over a second trusted proxy, such as a CDN", async () => {
    const cdn = (address: string) => through(`9.9.9.9, ${address}, 203.0.113.80`);
    expect(await counted(cdn("198.51.100.7"), cdn("198.51.100.7"), cdn("198.51.100.7"), cdn("192.0.2.1"))).toEqual([
      202, 202, 429, 202,
    ]);
  });

  it("counts the proxy itself when its header holds no address", async () => {
    expect(
      await counted(
        through("198.51.100.7, unknown"),
        through("192.0.2.1, unix:", visitor("3.3.3.3")),
        through("unix:, 203.0.113.80", visitor("4.4.4.4")),
        {},
      ),
    ).toEqual([202, 202, 202, 429]);
  });

  it("believes neither header from a machine that is not trusted", async () => {
    peer = "192.0.2.10";
    expect(await counted(through("1.1.1.1"), visitor("2.2.2.2"), through("3.3.3.3", visitor("4.4.4.4")))).toEqual([
      202, 202, 429,
    ]);
  });

  it("believes a forwarded visitor from loopback as before, with the setting or without", async () => {
    peer = "127.0.0.1";
    expect(await counted(visitor("198.51.100.7"), visitor("192.0.2.1"), visitor("8.8.8.8"))).toEqual([202, 202, 202]);
    // Loopback is not in this list, so an X-Forwarded-For from it is not read.
    expect(await counted(through("7.7.7.7"), through("6.6.6.6"), through("5.5.5.5"))).toEqual([202, 202, 429]);
  });

  it("counts the visitor for passkey challenges", async () => {
    peer = CONSOLE;
    const ask = async (address: string) =>
      (await api.app.request("/v1/auth/passkey/options", json({}, visitor(address)))).status;
    for (let n = 0; n < 30; n += 1) expect(await ask("198.51.100.7")).toBe(200);
    expect(await ask("198.51.100.7")).toBe(429);
    expect(await ask("192.0.2.1")).toBe(200);
  });

  it("counts the visitor for the code of a step-up", async () => {
    peer = CONSOLE;
    const signIn = async (email: string, from: string): Promise<string> => {
      expect((await api.app.request("/v1/auth/email/start", json({ email }, visitor(from)))).status).toBe(202);
      const res = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
      return SessionResponseSchema.parse(await res.json()).session.token;
    };
    const token = await signIn("step@example.com", "192.0.2.99");
    const stepUp = async (from: string) =>
      (await api.app.request("/v1/me/step-up/code/start", json({}, { ...bearer(token), ...visitor(from) }))).status;
    expect([await stepUp("198.51.100.7"), await stepUp("198.51.100.7"), await stepUp("198.51.100.7")]).toEqual([
      202, 202, 429,
    ]);
    expect(await stepUp("8.8.8.8")).toBe(202);
  });

  it("logs a failed sign-in with the visitor's network, not the Console's", async () => {
    peer = CONSOLE;
    const before = api.logger.lines.length;
    for (const from of ["198.51.100.7", "198.51.100.8", "192.0.2.1"]) {
      await api.app.request("/v1/auth/email/verify", json({ email: "no@example.com", code: "000000" }, visitor(from)));
    }
    const hashes = api.logger.lines
      .slice(before)
      .filter((line) => line.includes("sign-in refused"))
      .map((line) => /client=([0-9a-f]{8})/.exec(line)?.[1]);
    expect(hashes).toHaveLength(3);
    expect(hashes[0]).toBe(hashes[1]);
    expect(hashes[2]).not.toBe(hashes[0]);
  });

  it("limits attestations and hands on Clone Beacon reports by where they began", async () => {
    const key = (await createOrganization(api)).admin_key.key;
    const appId = (await createAppFor(api, key)).app.id;
    const challenge = async (headers: Record<string, string>) =>
      (await api.app.request("/v1/attest/challenge", json({ app_id: appId }, headers))).status;
    for (let n = 0; n < ATTEST_PER_PREFIX_PER_MINUTE; n += 1) {
      expect(await challenge(through(`${n}.1.1.1, 198.51.100.7`))).toBe(200);
    }
    expect(await challenge(through("250.1.1.1, 198.51.100.7"))).toBe(429);
    expect(await challenge(through("192.0.2.1"))).toBe(200);
    // Public routes: the Console speaks for nobody there, so its header is not read.
    peer = CONSOLE;
    for (let n = 0; n < ATTEST_PER_PREFIX_PER_MINUTE; n += 1) {
      expect(await challenge(visitor(`${n + 1}.1.1.1`))).toBe(200);
    }
    expect(await challenge(visitor("250.1.1.1"))).toBe(429);
    await api.app.request("/v1/beacon", json({}, visitor("8.8.8.8")));
    await api.app.request("/v1/beacon", json({}, through("1.1.1.1, 198.51.100.7")));
    expect(reported.splice(0)).toEqual([CONSOLE, "198.51.100.7"]);
  });
});

describe("without the setting (slice 61)", () => {
  it("counts the socket's peer, whatever a proxy writes", async () => {
    let peer = HOST;
    const api = await makeTestApi({
      now: () => new Date(T0),
      clientAddress: () => peer,
      signIn: { sink: mailbox(), codesPerDay: 1_000, codesPerClientPerDay: 2, codesPerAddressPerDay: 100 },
    });
    try {
      const statuses: number[] = [];
      for (const [email, header] of [
        ["a@example.com", { [XFF]: "198.51.100.7" }],
        ["b@example.com", { [CLIENT_ADDRESS_HEADER]: "192.0.2.1" }],
        ["c@example.com", { [XFF]: "8.8.8.8", [CLIENT_ADDRESS_HEADER]: "8.8.4.4" }],
      ] as const) {
        statuses.push((await api.app.request("/v1/auth/email/start", json({ email }, header))).status);
      }
      expect(statuses).toEqual([202, 202, 429]);
      // On loopback the Console is believed, and a proxy that wrote X-Forwarded-For is not the Console: a visitor can
      // send the Console's header through it (the review of slice 61).
      peer = "127.0.0.1";
      const ask = async (from: string, headers: Record<string, string> = {}) =>
        (
          await api.app.request(
            "/v1/auth/email/start",
            json({ email: `x${from}@example.com` }, { [CLIENT_ADDRESS_HEADER]: from, ...headers }),
          )
        ).status;
      expect([await ask("198.51.100.7"), await ask("192.0.2.1"), await ask("8.8.8.8")]).toEqual([202, 202, 202]);
      const proxied = { [XFF]: "203.0.113.9" };
      expect([await ask("1.1.1.1", proxied), await ask("2.2.2.2", proxied), await ask("3.3.3.3", proxied)]).toEqual([
        202, 202, 429,
      ]);
    } finally {
      await api.close();
    }
  });
});

describe("AR_TRUSTED_PROXIES at the start (slice 61)", () => {
  const before = process.env.AR_TRUSTED_PROXIES;
  const set = (value: string | undefined) => {
    if (value === undefined) delete process.env.AR_TRUSTED_PROXIES;
    else process.env.AR_TRUSTED_PROXIES = value;
  };
  afterAll(() => set(before));

  it("stops the start on a value it cannot read, before anything opens", async () => {
    set("10.0.0.5/8");
    await expect(startApi({ logger: captureLogger(), smtp: null })).rejects.toThrow('AR_TRUSTED_PROXIES: "10.0.0.5/8"');
  });

  it("says at the start whom it trusts, and uses it on real sockets", async () => {
    set("127.0.0.1");
    const logger = captureLogger();
    const api = await startApi({
      logger,
      smtp: null,
      port: 0,
      signIn: { sink: mailbox(), codesPerDay: 1_000, codesPerClientPerDay: 2, codesPerAddressPerDay: 100 },
    });
    try {
      expect(logger.lines.some((line) => line.includes("trusted proxies: 127.0.0.1/32"))).toBe(true);
      const statuses: number[] = [];
      for (const [n, from] of ["198.51.100.7", "198.51.100.7", "198.51.100.7", "192.0.2.1"].entries()) {
        const res = await fetch(
          `${api.url}/v1/auth/email/start`,
          json({ email: `s${n}@example.com` }, { [XFF]: `1.1.1.1, ${from}` }),
        );
        statuses.push(res.status);
      }
      expect(statuses).toEqual([202, 202, 429, 202]);
    } finally {
      await api.close();
    }
  });

  it("warns when `attached` finds no network but loopback", async () => {
    set("attached");
    vi.mocked(networkInterfaces).mockReturnValueOnce({
      lo: [{ cidr: "127.0.0.1/8" }],
      eth0: [{ cidr: "100.64.3.4/10" }, { cidr: "10.1.2.3/32" }],
    } as unknown as ReturnType<typeof networkInterfaces>);
    const logger = captureLogger();
    const api = await startApi({ logger, smtp: null, port: 0 });
    await api.close();
    expect(logger.lines.filter((line) => line.includes("AR_TRUSTED_PROXIES"))).toEqual([
      expect.stringContaining("found no private network"),
    ]);
  });

  it("does not warn when the proxy is named by its one address", async () => {
    set("192.0.2.10");
    const logger = captureLogger();
    const api = await startApi({ logger, smtp: null, port: 0 });
    await api.close();
    expect(logger.lines.filter((line) => line.includes("AR_TRUSTED_PROXIES"))).toEqual([]);
    expect(logger.lines.some((line) => line.includes("trusted proxies: 192.0.2.10/32"))).toBe(true);
  });

  it("says nothing without the setting", async () => {
    set(undefined);
    const logger = captureLogger();
    const api = await startApi({ logger, smtp: null, port: 0 });
    await api.close();
    expect(logger.lines.some((line) => line.includes("trusted proxies"))).toBe(false);
  });
});
