import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { VITALS_LIMITS } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSloService } from "../src/slo/service.ts";
import {
  bearer,
  createAppFor,
  createOrganization,
  expectProblem,
  json,
  makeTestApi,
  policyPath,
  put,
  type TestApi,
  withReason,
} from "./helpers.ts";

// Slice 43, found by the fuzzer: zod throws on a length that cannot be compared, and anybody could make the API answer
// 500 with a body of thirty bytes. Every 500 counts against the availability objective and its alarm.
const HOSTILE = { length: { toString: null } };
const TOKEN = `arv_${"v".repeat(43)}`;

describe("a body that makes the schema itself throw (slice 43)", () => {
  let api: TestApi;
  let admin: string;
  let shield: string;
  let appId: string;
  beforeAll(async () => {
    const first = await makeTestApi();
    api = await makeTestApi({ db: first.db, slo: createSloService({ db: first.db }), vitalsToken: TOKEN });
    admin = (await createOrganization(api)).admin_key.key;
    const created = await createAppFor(api, admin);
    shield = created.shield_key.key;
    appId = created.app.id;
  });
  afterAll(() => api.close());

  it("is refused as any other that does not fit, with and without a key", async () => {
    const requests: [string, RequestInit][] = [
      ["/v1/organizations", json({ name: HOSTILE })],
      ["/v1/attest", json({ signals: HOSTILE })],
      ["/v1/events", json({ protocol: 1, sdk: { name: "a", version: "1" }, events: HOSTILE }, bearer(shield))],
      ["/v1/ops/vitals", json({ cls: HOSTILE }, bearer(TOKEN))],
      ["/v1/apps", json({ name: HOSTILE }, bearer(admin))],
      [policyPath(appId, "development"), put({ rules: HOSTILE }, withReason(bearer(admin)))],
    ];
    for (const [path, init] of requests) {
      const problem = await expectProblem(await api.app.request(path, init), 400);
      expect(problem.type, path).toContain("validation");
      expect(problem.errors?.length, path).toBeGreaterThan(0);
    }
    expect(VITALS_LIMITS.bodyMaxBytes).toBeGreaterThan(JSON.stringify({ cls: HOSTILE }).length);
  });

  it("is told to the operator, by the kind of error only: a mistake in a schema of ours would look the same", async () => {
    api.logger.lines.length = 0;
    await api.app.request("/v1/organizations", json({ name: HOSTILE }));
    await api.app.request("/v1/organizations", json({ name: "" }));
    const lines = api.logger.lines.filter((line) => line.startsWith("request "));
    expect(lines.map((line) => / schema=(\w+)/.exec(line)?.[1])).toEqual(["TypeError", undefined]);
  });

  it("is refused for a name that the database cannot hold: NUL, and half of a pair", async () => {
    for (const name of ["a\u0000b", "a\ud800", "\udfff"]) {
      for (const [path, init] of [
        ["/v1/organizations", json({ name })],
        ["/v1/apps", json({ name }, bearer(admin))],
      ] as [string, RequestInit][]) {
        const problem = await expectProblem(await api.app.request(path, init), 400);
        expect(problem.errors?.[0]?.path, path).toBe("name");
      }
    }
  });

  it("counts as malformed for a Clone Beacon, whose answer never says", async () => {
    const answer = await api.app.request("/v1/beacon", {
      method: "POST",
      body: JSON.stringify({ a: appId, o: HOSTILE }),
    });
    expect(answer.status).toBe(204);
  });

  it("cannot reach a schema another way: the API reads with readWith only", () => {
    const root = join(import.meta.dirname, "../src");
    const direct = readdirSync(root, { recursive: true, encoding: "utf8" })
      .filter((file) => file.endsWith(".ts"))
      // `Schema.parse(…)` too: only the catalog of patches, which is our own, is read so.
      .filter((file) =>
        /\.safeParse(?:Async)?\(|(?<!\b(?:JSON|Date))\.parse(?:Async)?\(/.test(readFileSync(join(root, file), "utf8")),
      );
    expect(direct).toEqual([join("patches", "catalog.ts")]);
  });

  it("is refused for nesting more than 100 levels, before anything reads it level by level", async () => {
    const nested = (levels: number) => "[".repeat(levels) + "]".repeat(levels);
    const send = (path: string, body: string, headers: Record<string, string> = {}) =>
      api.app.request(path, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body,
      });
    const vectors = `[{"input":[${nested(20_000)}],"output":1}]`;
    const logic = `{"functions":[{"id":"a","description":"b","examples":[],"vectors":${vectors}}]}`;
    for (const [path, body, headers] of [
      // The size check of a Manifest writes it as JSON again, and the schema of a logic file takes any value.
      [`/v1/apps/${appId}/builds`, `{"manifest":${nested(20_000)}}`, bearer(admin)],
      [`/v1/apps/${appId}/builds`, `{"manifest":{},"logic":${logic}}`, bearer(admin)],
      ["/v1/events", `{"events":${nested(100)}}`, bearer(shield)],
      ["/v1/organizations", nested(101), {}],
      ["/v1/ops/vitals", nested(101), bearer(TOKEN)],
    ] as [string, string, Record<string, string>][]) {
      const problem = await expectProblem(await send(path, body, headers), 400);
      expect(problem.errors, path).toEqual([{ path: "", message: "The body nests more than 100 levels." }]);
    }
  });

  it("is read up to 100 levels, and brackets in a text are no levels", async () => {
    const levels = `${"[".repeat(99)}${"]".repeat(99)}`;
    const deep = await api.app.request("/v1/organizations", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: `{"name":${levels}}`,
    });
    expect((await expectProblem(deep, 400)).errors?.[0]?.path).toBe("name");
    // Behind an escaped quote, behind a backslash that is itself escaped, and as it is.
    for (const extra of [`a"${"[".repeat(101)}`, `${"{".repeat(101)}\\`, "[".repeat(101)]) {
      const made = await api.app.request("/v1/apps", json({ extra, name: "Shop", list: ["\\", extra] }, bearer(admin)));
      expect(made.status, extra).toBe(201);
    }
  });
});
