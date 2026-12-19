import { CLIENT_ADDRESS_HEADER } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 24i: a failed sign-in leaves a log line (the kind and a keyed hash of the client network, never the address),
// and the passkey challenge limit counts the visitor the Console forwards, not the Console's own loopback address.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-19T09:00:00.000Z");
const noSink: CodeSink = { send() {} };

describe("failed sign-ins and the passkey challenge limit (slice 24i)", () => {
  let api: TestApi;
  const clock = T0;

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(clock),
      // The API listens on loopback and the Console forwards the visitor's address.
      clientAddress: () => "127.0.0.1",
      signIn: { sink: noSink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
      webauthn: { rpId: "console.example.com", origin: "https://console.example.com", rpName: "Airverse" },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  const from = (address: string) => ({ [CLIENT_ADDRESS_HEADER]: address });

  it("counts the challenges of each forwarded visitor apart", async () => {
    const ask = (address: string) => api.app.request("/v1/auth/passkey/options", json({}, from(address)));
    for (let n = 0; n < 30; n += 1) expect((await ask("198.51.100.7")).status).toBe(200);
    await expectProblem(await ask("198.51.100.7"), 429);
    expect((await ask("203.0.113.9")).status).toBe(200);
  });

  it("holds the challenge limit across two API processes on one database (slice 24j)", async () => {
    // A second process: its own memory, the same database.
    const other = await makeTestApi({
      db: api.db,
      now: () => new Date(clock),
      clientAddress: () => "127.0.0.1",
      webauthn: { rpId: "console.example.com", origin: "https://console.example.com", rpName: "Airverse" },
    });
    const ask = (app: TestApi["app"]) =>
      app.request("/v1/auth/passkey/options", json({}, { [CLIENT_ADDRESS_HEADER]: "198.18.0.77" }));
    for (let n = 0; n < 15; n += 1) expect((await ask(api.app)).status).toBe(200);
    for (let n = 0; n < 15; n += 1) expect((await ask(other.app)).status).toBe(200);
    await expectProblem(await ask(api.app), 429);
    await expectProblem(await ask(other.app), 429);
  });

  it("logs a refused code and a refused passkey with the kind and a hash, never the address", async () => {
    const before = api.logger.lines.length;
    const code = await api.app.request(
      "/v1/auth/email/verify",
      json({ email: "nobody@example.com", code: "000000" }, from("192.0.2.55")),
    );
    await expectProblem(code, 401);
    const passkey = await api.app.request(
      "/v1/auth/passkey/verify",
      json(
        { id: "AAAA", client_data_json: "AAAA", authenticator_data: "AAAA", signature: "AAAA", user_handle: "AAAA" },
        from("192.0.2.55"),
      ),
    );
    await expectProblem(passkey, 401);
    const lines = api.logger.lines.slice(before).filter((line) => line.includes("sign-in refused"));
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/kind=code client=[0-9a-f]{8}$/);
    expect(lines[1]).toMatch(/kind=passkey client=[0-9a-f]{8}$/);
    // The same network gives the same hash within a run; no address and no address prefix appears.
    expect(lines[0]?.split("client=")[1]).toBe(lines[1]?.split("client=")[1]);
    expect(api.logger.lines.join("\n")).not.toMatch(/192\.0\.2|nobody@example/);
  });
});
