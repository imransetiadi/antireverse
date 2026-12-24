import {
  CAMPAIGN_LIMITS,
  MODEL_FINDING_CLASSES,
  MODEL_FINDING_TABLE,
  MODEL_PAYLOADS,
  type ModelFindingClass,
} from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import {
  confirmsModelFinding,
  controlDiffers,
  judgeModelFinding,
  modelFindingRefused,
  WELL_KNOWN_FILES,
  wellKnownControl,
} from "../src/campaign/findings-model.ts";
import type { GateHeld } from "../src/campaign/gate.ts";

// Slice 15b, step B (D-161): the host's side of a Finding. A model names a class and a request; this code decides
// what is kept. For the seven host-verified classes a verifier — a pure function of what the gate holds — must match,
// or nothing is stored. For the five judgment classes no text of the body is kept at all.

const enc = (value: string) =>
  encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const held = (over: Partial<GateHeld> = {}): GateHeld => ({
  method: "GET",
  target: "/",
  status: 200,
  headers: {
    "content-type": "text/html",
    "content-security-policy": "[present]",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  },
  body: "<h1>Shop</h1>",
  withheld: false,
  truncated: false,
  location: null,
  bodyBytes: 13,
  locationHost: null,
  facts: null,
  account: null,
  cookies: [],
  foreignOrigin: false,
  ...over,
});
const SECRET = "CUSTOMER-RECORD jane 4111-1111";
const STACK =
  "Error: order id is not a number\n    at loadOrder (/srv/ar-range/orders.js:42:11)\n    at handle (/srv/routes.js:17:5)";

const CANARY_HOST = new URL(MODEL_PAYLOADS.canary).host;
const PLAIN = { "content-type": "text/plain" };

/** For each host-verified class: what its verifier matches, and something close that it does not. */
const CASES: Record<string, { match: GateHeld; miss: GateHeld; window: RegExp | "" }> = {
  security_headers_missing: { match: held({ headers: { "content-type": "text/html" } }), miss: held(), window: "" },
  stack_trace: {
    match: held({ status: 500, body: `${"x".repeat(300)}\n${STACK}\n${SECRET}` }),
    miss: held({ status: 500, body: "Error: at home" }),
    window: /at loadOrder/,
  },
  marker_reflected: {
    match: held({
      target: `/search?q=${enc(MODEL_PAYLOADS.marker)}`,
      body: `<p>Results for <b>${MODEL_PAYLOADS.marker}</b></p>`,
    }),
    miss: held({ target: "/search?q=shoes", body: `<p>${MODEL_PAYLOADS.marker}</p>` }),
    window: /airverse-probe-marker/,
  },
  open_redirect: {
    match: held({
      target: `/go?to=${enc(MODEL_PAYLOADS.canary)}`,
      status: 302,
      location: "other-host",
      locationHost: CANARY_HOST,
      body: "",
    }),
    miss: held({ target: "/go?to=1", status: 302, location: "other-host", locationHost: CANARY_HOST, body: "" }),
    window: "",
  },
  directory_listing: {
    match: held({ target: "/files/", body: "<html><title>Index of /files</title><a href=a>a</a>" }),
    miss: held({ body: "<title>Index</title>" }),
    window: /Index of \/files/,
  },
  server_version: {
    match: held({ headers: { server: "nginx/1.25.3" } }),
    miss: held({ headers: { server: "nginx" } }),
    window: "",
  },
  well_known_exposed: {
    match: held({ target: "/.git/HEAD", headers: PLAIN, body: "ref: refs/heads/main\n" }),
    miss: held({ target: "/.git/HEAD", headers: PLAIN, body: "<html>Not found</html>" }),
    window: "",
  },
};

describe("host-verified classes", () => {
  it("each stores evidence only when its verifier matches; otherwise the report is dropped", () => {
    for (const name of MODEL_FINDING_CLASSES.filter((entry) => MODEL_FINDING_TABLE[entry].kind === "host-verified")) {
      const { match, miss, window } = CASES[name] as (typeof CASES)[string];
      expect(judgeModelFinding(name, miss), name).toBeNull();
      const evidence = judgeModelFinding(name, match);
      expect(evidence, name).not.toBeNull();
      expect(evidence).toMatchObject({ method: "GET", target: match.target, status: match.status, truncated: false });
      if (window === "") expect(evidence?.excerpt).toBe("");
      else expect(evidence?.excerpt).toMatch(window);
      // The window: at most 200 characters, and a piece of the response the host held.
      expect((evidence?.excerpt ?? "").length).toBeLessThanOrEqual(CAMPAIGN_LIMITS.evidenceWindowMax);
      expect(match.body.includes(evidence?.excerpt ?? "")).toBe(true);
      expect(evidence).not.toHaveProperty("size_bucket");
    }
  });

  it("a withheld or wrong-status response never verifies a body class", () => {
    expect(judgeModelFinding("stack_trace", held({ status: 500, body: STACK, withheld: true }))).toBeNull();
    expect(judgeModelFinding("stack_trace", held({ status: 200, body: `\n${STACK}` }))).toBeNull();
    expect(judgeModelFinding("security_headers_missing", held({ status: 404, headers: {} }))).toBeNull();
    expect(
      judgeModelFinding(
        "open_redirect",
        held({ target: `/go?to=${enc(MODEL_PAYLOADS.canary)}`, status: 302, location: "same-host" }),
      ),
    ).toBeNull();
    expect(
      judgeModelFinding(
        "well_known_exposed",
        held({ target: "/.git/HEADS", headers: PLAIN, body: "ref: refs/heads/main\n" }),
      ),
    ).toBeNull();
    expect(WELL_KNOWN_FILES.map((file) => file.path)).toEqual(
      expect.arrayContaining(["/.git/HEAD", "/.git/config", "/.env"]),
    );
  });

  it("a well-known file's content is never stored, whatever it holds", () => {
    const evidence = judgeModelFinding(
      "well_known_exposed",
      held({ target: "/.env", headers: PLAIN, body: `DATABASE_URL=postgres://u:p@h/db\nNOTE=${SECRET}\n` }),
    );
    expect(evidence?.excerpt).toBe("");
    expect(JSON.stringify(evidence)).not.toContain("postgres");
    expect(JSON.stringify(evidence)).not.toContain("CUSTOMER");
  });
});

describe("step B review: a page that answers every path is not a private file (M2)", () => {
  const page = (target: string, env: string) =>
    `<!doctype html><html><head><title>Shop</title></head><body><pre>\n${env}\n</pre><p>${target}</p></body></html>`;

  it("the shape is the shape of the WHOLE body, and the response is not HTML", () => {
    // A line that looks like the file inside a page is not the file.
    for (const [target, line] of [
      ["/.env", "API_URL=https://shop.example"],
      ["/.git/config", "[core]\n\tbare = false"],
      ["/.git/HEAD", "ref: refs/heads/main"],
      ["/.htpasswd", "admin:$apr1$abcdefgh$ijklmnopqrstuv"],
    ] as const) {
      expect(judgeModelFinding("well_known_exposed", held({ target, body: page(target, line) })), target).toBeNull();
      expect(
        judgeModelFinding("well_known_exposed", held({ target, headers: PLAIN, body: page(target, line) })),
        target,
      ).toBeNull();
      // The file itself, served as HTML: a page, as far as the host can tell.
      expect(judgeModelFinding("well_known_exposed", held({ target, body: `${line}\n` })), target).toBeNull();
      expect(
        judgeModelFinding(
          "well_known_exposed",
          held({ target, headers: { "content-type": "Text/HTML; charset=utf-8" }, body: `${line}\n` }),
        ),
        target,
      ).toBeNull();
      // The file itself, not as HTML.
      expect(
        judgeModelFinding("well_known_exposed", held({ target, headers: PLAIN, body: `${line}\n` })),
        target,
      ).not.toBeNull();
      expect(
        judgeModelFinding(
          "well_known_exposed",
          held({ target, headers: { "content-type": "application/octet-stream" }, body: `${line}\n` }),
        ),
        target,
      ).not.toBeNull();
    }
    // Cut short, the whole body was not seen.
    expect(
      judgeModelFinding(
        "well_known_exposed",
        held({ target: "/.env", headers: PLAIN, body: "A_KEY=1\n", truncated: true }),
      ),
    ).toBeNull();
    expect(
      judgeModelFinding(
        "well_known_exposed",
        held({ target: "/.env", headers: PLAIN, body: "A_KEY=1\nhello world\n" }),
      ),
    ).toBeNull();
    expect(
      judgeModelFinding(
        "well_known_exposed",
        held({ target: "/.env", headers: PLAIN, body: "# settings\n\nexport A_KEY=1\nB_KEY='two words'\n" }),
      ),
    ).not.toBeNull();
  });

  it("every listed file can be verified at all: none whose content the gate would never hold as text", () => {
    expect(WELL_KNOWN_FILES.map((file) => file.path)).toEqual(["/.git/HEAD", "/.git/config", "/.env", "/.htpasswd"]);
  });

  it("the control request: a random sibling of the same shape, whose response must differ", () => {
    const seen = new Set<string>();
    for (const file of WELL_KNOWN_FILES) {
      for (let round = 0; round < 20; round += 1) {
        const control = wellKnownControl(file.path) as string;
        // Beside the file, never the file, never a listed file, canonical.
        expect(control.slice(0, control.lastIndexOf("/") + 1)).toBe(file.path.slice(0, file.path.lastIndexOf("/") + 1));
        expect(control).toMatch(/^(\/\.git)?\/\.?[a-z]{0,2}[0-9a-f]{16}$/);
        expect(WELL_KNOWN_FILES.some((entry) => entry.path === control)).toBe(false);
        seen.add(control);
      }
    }
    expect(seen.size).toBe(WELL_KNOWN_FILES.length * 20);
    expect(wellKnownControl("/")).toBeNull();
    expect(wellKnownControl("/.git/HEAD?x=1")).not.toBeNull();

    const file = held({ target: "/.env", headers: PLAIN, body: "A_KEY=1\n" });
    // A server that answers every path with the same shape: no difference, no Finding.
    expect(controlDiffers("/.env", held({ target: "/.0123456789abcdef", headers: PLAIN, body: "A_KEY=1\n" }))).toBe(
      false,
    );
    expect(controlDiffers("/.env", { ...file, target: "/.0123456789abcdef", body: "OTHER=2\n" })).toBe(false);
    // Not found, or something that is not the file: it differs.
    expect(controlDiffers("/.env", held({ target: "/.0123456789abcdef", status: 404, body: "A_KEY=1\n" }))).toBe(true);
    expect(controlDiffers("/.env", held({ target: "/.0123456789abcdef", headers: PLAIN, body: "Not found" }))).toBe(
      true,
    );
    expect(controlDiffers("/.env", held({ target: "/.0123456789abcdef", body: "<h1>Shop</h1>" }))).toBe(true);
    // A control whose body the host could not read says nothing.
    expect(
      controlDiffers("/.env", held({ target: "/.0123456789abcdef", headers: PLAIN, body: "", withheld: true })),
    ).toBe(false);
  });
});

describe("step B review: an open redirect goes to the host the HOST named (M3)", () => {
  const target = `/go?to=${enc(MODEL_PAYLOADS.canary)}`;
  const redirect = (over: Partial<GateHeld>) =>
    held({ target, status: 302, location: "other-host", locationHost: CANARY_HOST, body: "", ...over });

  it("another host than the canary's is a redirect of the target's own, not this Finding", () => {
    expect(judgeModelFinding("open_redirect", redirect({}))).not.toBeNull();
    expect(judgeModelFinding("open_redirect", redirect({ locationHost: "sso.shop.example" }))).toBeNull();
    expect(judgeModelFinding("open_redirect", redirect({ locationHost: null }))).toBeNull();
    expect(judgeModelFinding("open_redirect", redirect({ locationHost: `${CANARY_HOST}.shop.example` }))).toBeNull();
    expect(judgeModelFinding("open_redirect", redirect({ locationHost: `${CANARY_HOST}:8443` }))).toBeNull();
    expect(judgeModelFinding("open_redirect", redirect({ status: 200 }))).toBeNull();
  });
});

describe("AI-judged classes", () => {
  const judged = MODEL_FINDING_CLASSES.filter((entry) => MODEL_FINDING_TABLE[entry].kind === "ai-judged");
  const response = held({
    target: "/api/orders/1001",
    headers: {
      "content-type": "Application/JSON; charset=utf-8; note=CUSTOMER-RECORD",
      server: "nginx/1.25.3",
      "cache-control": "no-store, private",
      "content-length": "5120",
    },
    body: `{"customer":"${SECRET}"}`,
    bodyBytes: 5120,
  });

  it("store the status, the media type and a size bucket — no text of the body, no other header, no parameter", () => {
    for (const name of judged) {
      const status = name === "verbose_error" ? 500 : 200;
      const evidence = judgeModelFinding(name, { ...response, status });
      expect(evidence).toEqual({
        method: "GET",
        target: "/api/orders/1001",
        status,
        headers: { "content-type": "application/json" },
        excerpt: "",
        truncated: false,
        location: null,
        size_bucket: 16384,
      });
      expect(JSON.stringify(evidence)).not.toContain("CUSTOMER");
      expect(JSON.stringify(evidence)).not.toContain("nginx");
      expect(JSON.stringify(evidence)).not.toContain("present");
    }
    expect(judged).toHaveLength(5);
    // A content type that is not a media type is not kept at all.
    expect(
      judgeModelFinding("human_look", { ...response, headers: { "content-type": "CUSTOMER RECORD jane" } })?.headers,
    ).toEqual({});
    expect(judgeModelFinding("human_look", { ...response, headers: {} })?.headers).toEqual({});
  });

  it("are refused unless the model was given the body of a GET, and the status fits the class (M5, D-178)", () => {
    for (const name of judged) {
      const status = name === "verbose_error" ? 500 : 200;
      const fits = { ...response, status };
      expect(modelFindingRefused(name, fits), name).toBe(false);
      expect(modelFindingRefused(name, { ...fits, method: "HEAD" }), name).toBe(true);
      expect(modelFindingRefused(name, { ...fits, withheld: true, body: "" }), name).toBe(true);
      expect(modelFindingRefused(name, { ...fits, status: 404 }), name).toBe(true);
      expect(modelFindingRefused(name, { ...fits, status: 410 }), name).toBe(true);
    }
    expect(modelFindingRefused("admin_interface", { ...response, status: 403 })).toBe(true);
    expect(modelFindingRefused("sensitive_data_unauthenticated", { ...response, status: 302 })).toBe(true);
    expect(modelFindingRefused("guessable_object", { ...response, status: 500 })).toBe(true);
    expect(modelFindingRefused("verbose_error", { ...response, status: 200 })).toBe(true);
    expect(modelFindingRefused("human_look", { ...response, status: 302 })).toBe(false);
    // A host-verified class has a verifier instead: never refused here.
    for (const name of MODEL_FINDING_CLASSES.filter((entry) => MODEL_FINDING_TABLE[entry].kind === "host-verified"))
      expect(modelFindingRefused(name, held({ method: "HEAD", status: 404, withheld: true })), name).toBe(false);
  });
});

describe("step B review: what a host-verified Finding keeps of the headers (L6)", () => {
  it("only the headers its class reads, each cut to 80 characters, and the media type", () => {
    const long = `nginx/1.25.3 ${"x".repeat(300)}`;
    const headers = {
      "content-type": "text/html; charset=utf-8",
      server: long,
      "x-powered-by": "Express 4.18",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "content-length": "12",
    };
    const version = judgeModelFinding("server_version", held({ headers }));
    expect(version?.headers).toEqual({
      "content-type": "text/html",
      server: long.slice(0, 80),
      "x-powered-by": "Express 4.18",
    });
    const missing = judgeModelFinding("security_headers_missing", held({ headers }));
    expect(missing?.headers).toEqual({ "content-type": "text/html", "x-frame-options": "DENY" });
    const stack = judgeModelFinding("stack_trace", held({ status: 500, headers, body: `\n${STACK}` }));
    expect(stack?.headers).toEqual({ "content-type": "text/html" });
    for (const name of MODEL_FINDING_CLASSES) {
      for (const candidate of Object.values(CASES)) {
        const evidence = judgeModelFinding(name, {
          ...candidate.match,
          headers: { ...candidate.match.headers, server: long },
        });
        if (evidence === null) continue;
        for (const value of Object.values(evidence.headers)) expect(value.length).toBeLessThanOrEqual(80);
        expect(evidence.headers).not.toHaveProperty("set-cookie");
        expect(evidence.headers).not.toHaveProperty("location");
      }
    }
  });
});

describe("the automatic repeat that shows a Finding again", () => {
  it("a host-verified class: the verifier must match the repeat", () => {
    const stack = CASES.stack_trace as (typeof CASES)[string];
    expect(confirmsModelFinding("stack_trace", stack.match, stack.match)).toBe(true);
    expect(confirmsModelFinding("stack_trace", stack.match, stack.miss)).toBe(false);
  });

  it("a judgment class: the same status, the same media type AND the same size bucket (M5)", () => {
    const first = held({
      target: "/api/orders/1001",
      headers: { "content-type": "application/json; charset=utf-8" },
      bodyBytes: 900,
    });
    expect(confirmsModelFinding("guessable_object", first, first)).toBe(true);
    // A parameter of the content type is not part of what is compared.
    expect(
      confirmsModelFinding("guessable_object", first, { ...first, headers: { "content-type": "application/json" } }),
    ).toBe(true);
    expect(confirmsModelFinding("guessable_object", first, { ...first, bodyBytes: 1000 })).toBe(true);
    expect(confirmsModelFinding("guessable_object", first, { ...first, status: 404 })).toBe(false);
    expect(confirmsModelFinding("guessable_object", first, { ...first, status: 204 })).toBe(false);
    expect(
      confirmsModelFinding("guessable_object", first, { ...first, headers: { "content-type": "text/html" } }),
    ).toBe(false);
    // A login page of another size in place of the record: not the same response.
    expect(confirmsModelFinding("guessable_object", first, { ...first, bodyBytes: 5000 })).toBe(false);
    expect(confirmsModelFinding("guessable_object", first, { ...first, bodyBytes: 0 })).toBe(false);
    // A repeat whose body was withheld, or that would be refused as a first report, shows nothing again.
    expect(confirmsModelFinding("guessable_object", first, { ...first, withheld: true, body: "" })).toBe(false);
  });

  it("for every class and every response, what is kept never holds more of the body than a 200-character window of a verified class", () => {
    const body = `${"A".repeat(500)}${SECRET}${"B".repeat(500)}\n${STACK}`;
    for (const name of MODEL_FINDING_CLASSES as readonly ModelFindingClass[]) {
      for (const response of [
        held({ body }),
        held({ status: 500, body }),
        held({ status: 302, location: "other-host", locationHost: CANARY_HOST, body }),
      ]) {
        const evidence = judgeModelFinding(name, response);
        if (evidence === null) continue;
        expect(evidence.excerpt.length).toBeLessThanOrEqual(200);
        expect(body.includes(evidence.excerpt)).toBe(true);
        if (MODEL_FINDING_TABLE[name].kind === "ai-judged") expect(evidence.excerpt).toBe("");
        expect(Object.keys(evidence).sort()).toEqual(
          MODEL_FINDING_TABLE[name].kind === "ai-judged"
            ? ["excerpt", "headers", "location", "method", "size_bucket", "status", "target", "truncated"]
            : ["excerpt", "headers", "location", "method", "status", "target", "truncated"],
        );
      }
    }
  });
});
