import { SCAN_ACCOUNT_CLASSES, SCAN_FINDING_CLASSES } from "@antireverse/protocol";
import { createReferenceApi } from "@antireverse/range/api";
import { describe, expect, it } from "vitest";
import { type FakeAnswer, HOST, scan } from "./campaign-scan-helpers.ts";

// What the independent review of slice 52 found, one test for each: what the scanner sends, logs, reports and says it
// covered, on targets that are hostile, broken or merely usual.

const HSTS = { "strict-transport-security": "max-age=1" };
const HTML = { "content-type": "text/html", ...HSTS };
const json = (value: unknown, status = 200): FakeAnswer => ({ status, headers: HSTS, body: JSON.stringify(value) });
const page = (body: string): FakeAnswer => ({ headers: HTML, body });
const missing = json({ error: "not found" }, 404);
/** A target with these answers and 404 for everything else. */
const site =
  (answers: Record<string, FakeAnswer>) =>
  (target: string): FakeAnswer =>
    answers[target] ?? missing;
const links = (...hrefs: string[]) => page(hrefs.map((href) => `<a href="${href}">x</a>`).join(""));
const classes = (run: { findings: { class: string }[] }) => run.findings.map((finding) => finding.class).sort();

describe("addresses that change something", () => {
  it("are not requested when the word stands inside a query value", async () => {
    const run = await scan(
      site({
        "/": links(
          "/index.php?r=user/delete&id=5",
          "/index.php?r=site/logout",
          "/run?cmd=delete:5",
          "/tool?do=remove,5",
          "/index.php?r=site/index",
        ),
      }),
    );
    expect(run.targets.filter((target) => /delete|logout|remove/.test(target))).toEqual([]);
    expect(run.targets).toContain("/index.php?r=site%2Findex");
  });
});

describe("what redaction would hide", () => {
  const TOKEN = "aB3xK9mQ7pL2vN8rT5wY1zC4";
  it("is neither requested nor logged, whether JSON or a redirect shows it", async () => {
    const run = await scan(
      site({
        "/v1/me": json({
          invite_url: `/invite/${TOKEN}`,
          login: "/magic?api_key=k3y-Value-77",
          session: "/session/start?access_token=AbCdEf123456SecretValue",
          orders: "/v1/orders",
        }),
        "/v1/hop": { status: 302, headers: { ...HSTS, location: `/invite/${TOKEN}` } },
      }),
      { endpoints: [{ path: "/v1/me" }, { path: "/v1/hop" }] },
    );
    const kept = JSON.stringify([run.targets, run.rows]);
    for (const value of [TOKEN, "k3y-Value-77", "AbCdEf123456SecretValue"]) expect(kept).not.toContain(value);
    expect(run.targets).toContain("/v1/orders");
  });
});

describe("a declared sign-in", () => {
  const api = () => createReferenceApi({ host: HOST });
  it("is judged although the endpoint was known before the description said so", async () => {
    for (const path of ["/v1/users", "/v1/users?page=1"]) {
      const known = await scan((target) => (target === "/" ? links(path) : api().answer("GET", target)));
      expect(classes(known), path).toContain("declared_auth_missing");
    }
    const listed = await scan((target) => api().answer("GET", target), { endpoints: [{ path: "/v1/users" }] });
    expect(classes(listed)).toContain("declared_auth_missing");
  });

  it("holds for every record of its shape", async () => {
    const run = await scan(
      site({
        "/": links("/v1/bills/7", "/v1/bills/8"),
        "/v1/bills/7": json({ id: 7, amount: 5 }),
        "/v1/bills/8": json({ id: 8, amount: 6 }),
        "/openapi.json": json({
          openapi: "3.0.0",
          paths: { "/v1/bills/{id}": { get: { security: [{ bearer: [] }] } } },
        }),
      }),
    );
    expect(classes(run)).toContain("declared_auth_missing");
  });
});

describe("answers of healthy systems", () => {
  it("no Strict-Transport-Security is a finding on a page that exists, not on a 404", async () => {
    const run = await scan((target) => (target === "/" ? json({ ok: true }) : { status: 404, body: "{}" }), {
      endpoints: [{ path: "/v1/gone" }],
    });
    expect(classes(run)).toEqual([]);
    // The host sends it, though not everywhere: browsers keep it.
    const partly = await scan((target) => (target === "/" ? json({ ok: true }) : { body: '{"a":1}' }), {
      endpoints: [{ path: "/v1/a" }],
    });
    expect(classes(partly)).toEqual([]);
  });

  it("a server error is the value's only when the plain address still works", async () => {
    let down = false;
    const run = await scan(
      (target) => {
        if (target.includes("airverse-probe")) down = true;
        if (down) return { status: 502, headers: HSTS };
        return target === "/v1/a/5" ? json({ id: "x", a: 1 }) : missing;
      },
      { endpoints: [{ path: "/v1/a/5" }] },
    );
    expect(run.targets).toContain("/v1/a/airverse-probe");
    expect(classes(run)).toEqual([]);
  });

  it("a sign-in on another host is a sign-in", async () => {
    const run = await scan(
      site({
        "/app": { status: 302, headers: { ...HSTS, location: "https://acme.eu.auth0.com/authorize?client_id=x" } },
        "/admin": { status: 302, headers: { ...HSTS, location: "https://login.acme-shop.io/?next=x" } },
        "/shop": { status: 302, headers: { ...HSTS, location: "https://www.acme-shop.io/" } },
      }),
      { endpoints: [{ path: "/app" }, { path: "/admin" }, { path: "/shop" }] },
    );
    expect(run.coverage).toMatchObject({ sign_in: 2, found: { listed: 3 } });
  });
});

describe("what is said to be covered", () => {
  it("a guess that is answered as a made-up path is no endpoint", async () => {
    const closed = await scan(() => json({ message: "Unauthorized" }, 401), { endpoints: [{ path: "/v1/a" }] });
    expect(closed.coverage).toMatchObject({ found: { listed: 1, seed: 0 }, tested: 1, sign_in: 1 });
    const home = await scan(() => ({ status: 302, headers: { ...HSTS, location: "/" } }));
    expect(home.coverage.found.seed).toBeLessThanOrEqual(1);
  });

  it("one refusal with status 200 for every path is a refusal, not a missing page", async () => {
    const run = await scan(() => json({ success: false, message: "Please sign in" }), {
      endpoints: [{ path: "/v1/a" }, { path: "/v1/b" }],
    });
    expect(run.coverage).toMatchObject({ found: { listed: 2, seed: 0 }, missing: 0, sign_in: 2 });
  });

  it("an answer that cannot be read is no clean check, and is counted", async () => {
    const run = await scan(
      (target) =>
        target.startsWith("/v1/")
          ? {
              headers: { ...HSTS, "content-type": "application/json; charset=iso-8859-1" },
              body: '{"password":"x-1234"}',
            }
          : { status: 404, headers: { ...HSTS, "content-type": "application/json; charset=iso-8859-1" }, body: "{}" },
      { endpoints: ["/v1/a", "/v1/b"].map((path) => ({ path, secured: true })) },
    );
    expect(run.coverage).toMatchObject({ tested: 2, unreadable: 2 });
    expect(run.state.checks.get("declared_auth_missing")).toBe("inconclusive");
    expect(run.state.checks.get("secret_field_exposed")).toBe("inconclusive");
    expect(run.checks.inconclusive).toBeGreaterThanOrEqual(3);
    expect(run.checks.ran + run.checks.skipped + run.checks.inconclusive).toBe(
      SCAN_FINDING_CLASSES.length - SCAN_ACCOUNT_CLASSES.length,
    );
  });

  it("a check whose paths the Rules exclude did not run", async () => {
    const run = await scan(() => missing, {
      exclusions: ["/.env", "/.git", "/metrics", "/actuator", "/debug", "/server-status", "/phpinfo.php"],
    });
    expect(run.targets.filter((target) => /env|git|metrics|actuator|debug|server|php/.test(target))).toEqual([]);
    expect(run.state.checks.has("operator_page_exposed")).toBe(false);
  });

  it("a real identifier may lead to an excluded path: it is not asked for, and said to be excluded", async () => {
    const paths = Object.fromEntries(
      Array.from({ length: 22 }, (_, n) => [`/c/{id}/part-${String.fromCharCode(97 + n)}`, { get: {} }]),
    );
    const listing = (...ids: number[]) =>
      scan(
        site({
          "/openapi.json": json({ openapi: "3.0.0", paths: { "/c": { get: {} }, ...paths } }),
          "/c": json(ids.map((id) => ({ id }))),
        }),
        { exclusions: ["/c/7"] },
      );
    const only = await listing(7);
    expect(only.end).toBe("checks_complete");
    expect(only.targets.filter((target) => target.startsWith("/c/7"))).toEqual([]);
    expect(only.coverage.untested).toMatchObject({ excluded: 22, no_answer: 0 });
    // Another record that is not excluded serves as well.
    const two = await listing(7, 8);
    expect(two.end).toBe("checks_complete");
    expect(two.targets).toContain("/c/8/part-a");
    expect(two.targets.filter((target) => target.startsWith("/c/7"))).toEqual([]);
  });
});

describe("one large page for every path", () => {
  const listed = Array.from({ length: 40 }, (_, n) => ({
    path: `/v1/kind-${String.fromCharCode(97 + (n % 26))}${n}x`,
  }));
  it("does not use up the bytes before the list is tested", async () => {
    const shell = page(`<html><body>${"<p>shell of the application</p>\n".repeat(10_000)}</body></html>`);
    const run = await scan((target) => (target.startsWith("/v1/kind-") ? json({ kind: target }) : shell), {
      endpoints: listed,
    });
    expect(run.coverage.untested.budget).toBe(0);
    expect(run.coverage.tested).toBeGreaterThanOrEqual(40);
  });

  it("leaves room for the scripts, and two different large pages are not one", async () => {
    const rest = "<p>shell of the application</p>\n".repeat(3300);
    const run = await scan(
      (target) => {
        if (target === "/assets/app.js")
          return { headers: { ...HSTS, "content-type": "text/javascript" }, body: 'fetch("/api/users")' };
        if (target === "/api/users") return json([{ email: "a@acme-shop.io" }, { email: "b@acme-shop.io" }]);
        if (target === "/catalogue")
          return page(Array.from({ length: 5000 }, (_, n) => `<li>article number ${n * 7}</li>`).join("\n"));
        return page(`<html><script src="/assets/app.js"></script><body>${rest}</body></html>`);
      },
      { endpoints: [{ path: "/catalogue" }] },
    );
    expect(classes(run)).toContain("personal_data_exposed");
    expect(run.coverage.missing).toBe(0);
  });

  it("a large API description is still read whole", async () => {
    const paths = Object.fromEntries(
      Array.from({ length: 150 }, (_, n) => [`/v1/${"long".repeat(20)}${n}y`, { get: { summary: "s".repeat(500) } }]),
    );
    const run = await scan(site({ "/openapi.json": json({ openapi: "3.0.0", paths }) }));
    expect(run.coverage.found.description).toBe(150);
    // The paths may stand behind everything else.
    const late = await scan(
      site({ "/openapi.json": json({ openapi: "3.0.0", components: { a: "x".repeat(90_000) }, paths }) }),
    );
    expect(late.coverage.found.description).toBe(150);
  });
});

describe("passive", () => {
  it("fills in no parameter and derives no address", async () => {
    const run = await scan(
      site({
        "/": page(`<script>fetch(\`/api/users/\${id}\`); fetch("/api/teams")</script>`),
        "/api/teams": json([{ id: 41 }, { id: 42 }]),
        "/v1/orders": json([{ id: 1001 }, { id: 1002 }]),
        "/v1/orders/1": json({ id: 1, total: 4 }),
      }),
      { intensity: "passive", endpoints: [{ path: "/v1/orders" }, { path: "/v1/orders/1" }] },
    );
    expect(run.targets).toContain("/api/teams");
    expect(run.targets).toContain("/v1/orders/1");
    expect(run.targets.filter((target) => /users|1001|41/.test(target))).toEqual([]);
    expect(run.coverage.untested.unknown_id).toBe(1);
  });

  it("a description's address is asked for only where its own example fills it", async () => {
    const parameters = [{ name: "id", in: "path", example: 77 }];
    const run = await scan(
      site({
        "/": links("/openapi.json"),
        "/openapi.json": json({
          openapi: "3.0.0",
          paths: { "/v1/bills/{id}": { get: { parameters } }, "/v1/carts/{id}": { get: {} } },
        }),
      }),
      { intensity: "passive" },
    );
    expect(run.targets).toContain("/v1/bills/77");
    expect(run.targets).not.toContain("/v1/carts/1");
    expect(run.coverage.untested.unknown_id).toBe(1);
  });

  it("a path the creator typed is requested as it was typed, beside the real record", async () => {
    const run = await scan(site({ "/v1/orders": json([{ id: 1001 }]), "/v1/orders/1": json({ id: 1, total: 4 }) }), {
      endpoints: [{ path: "/v1/orders" }, { path: "/v1/orders/1" }],
    });
    expect(run.targets).toContain("/v1/orders/1");
    expect(run.targets).toContain("/v1/orders/1001");
    expect(run.coverage.found.listed).toBe(2);
  });
});
