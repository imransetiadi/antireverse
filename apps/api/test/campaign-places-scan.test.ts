import type { CampaignAccount, CampaignEndpoint } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { type FakeAnswer, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 60: three more places where a value of a request may end up — the name of a file, the text of a template, the
// filter of a document database — each against targets that have the weakness and against those that only look like it.

const json = (value: unknown, status = 200): FakeAnswer => ({ status, body: JSON.stringify(value) });
const none = json({ error: "not found" }, 404);
const page = (body: string): FakeAnswer => ({ headers: { "content-type": "text/html" }, body });
const text = (body: string): FakeAnswer => ({ headers: { "content-type": "application/octet-stream" }, body });

type Headers = Readonly<Record<string, string>>;
type Route = (params: URLSearchParams, headers: Headers) => FakeAnswer;
const run = (route: Route, query: NonNullable<CampaignEndpoint["query"]>, options: ScanOptions = {}) =>
  scan(
    (asked, _n, headers) => {
      const url = new URL(asked, "https://target.example");
      return url.pathname === "/v1/thing" ? route(url.searchParams, headers) : none;
    },
    { endpoints: [{ path: "/v1/thing", query }], ...options },
  );
const of = (result: Awaited<ReturnType<typeof run>>, name: string) =>
  result.findings.filter((finding) => finding.class === name);
const sent = (result: Awaited<ReturnType<typeof run>>) => result.targets.map((one) => decodeURIComponent(one));

const OS_RELEASE =
  'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n';
const FILES: Record<string, string> = {
  "/srv/reports/june.txt": "June: 14 orders",
  "/etc/os-release": OS_RELEASE,
};
/** What a file system makes of a path. */
const resolved = (path: string): string => {
  const parts: string[] = [];
  for (const part of path.split("/"))
    if (part === "..") parts.pop();
    else if (part !== "" && part !== ".") parts.push(part);
  return `/${parts.join("/")}`;
};
const read = (path: string): string | undefined => FILES[resolved(path)];

describe("a value that names a file (SC-19)", () => {
  const wrapped: [string, (content: string) => FakeAnswer][] = [
    ["as it is", text],
    ["in JSON", (content) => json({ content })],
    ["in a page", (content) => page(`<pre>${content.replace(/"/g, "&quot;")}</pre>`)],
  ];
  it.each(wrapped)("leaves the folder with dots: found, confirmed, %s", async (_, wrap) => {
    const result = await run(
      (params) => {
        const content = read(`/srv/reports/${params.get("file")}`);
        return content === undefined ? none : wrap(content);
      },
      [{ name: "file", value: "june.txt" }],
    );
    expect(of(result, "file_outside_folder")).toMatchObject([{ path: "/v1/thing", state: "confirmed" }]);
    expect(JSON.stringify(result.findings)).not.toContain("June");
  });

  it("is taken as an absolute path: found, by the value alone or by the name alone", async () => {
    const absolute: Route = (params) => {
      const name = params.get("report") ?? params.get("q") ?? "";
      if (name === "") return json({ error: "which one?" }, 400);
      const content = name.startsWith("/") ? FILES[name] : FILES[`/srv/reports/${name}`];
      return content === undefined || name.includes("..") ? none : text(content);
    };
    for (const query of [[{ name: "report" }], [{ name: "q", value: "june.txt" }]])
      expect(of(await run(absolute, query), "file_outside_folder")).toHaveLength(1);
  });

  it("asks for no file that names a user, and for none where nothing names a file", async () => {
    const result = await run(
      () => json({ ok: true, id: 7 }),
      [
        { name: "file", value: "june.txt" },
        { name: "colour", value: "red" },
        { name: "page", value: "2" },
      ],
    );
    const files = sent(result).filter((one) => one.includes("/etc/"));
    expect(files.length).toBe(2);
    for (const one of files) expect(one).toMatch(/file=(?:\.\.\/){0,8}\/?etc\/os-release/);
  });

  it("no Finding: a server that checks the folder, one that repeats the value, one that always shows it", async () => {
    const checked: Route = (params) => {
      const path = resolved(`/srv/reports/${params.get("file")}`);
      const content = path.startsWith("/srv/reports/") ? FILES[path] : undefined;
      return content === undefined ? none : text(content);
    };
    const routes: Route[] = [
      checked,
      (params) => json({ error: `ID=${params.get("file")} NAME=${params.get("file")} not found` }, 400),
      () => text(OS_RELEASE),
      () => json({ note: "NAME= and ID= are fields of /etc/os-release" }),
    ];
    for (const route of routes)
      expect(of(await run(route, [{ name: "file", value: "june.txt" }]), "file_outside_folder")).toEqual([]);
  });
});

describe("what shows that the file was read", () => {
  const shown = async (content: string, type = "text/plain") => {
    const route: Route = (params) =>
      /os-release$/.test(params.get("file") ?? "")
        ? { headers: { "content-type": type }, body: content }
        : text("June");
    const [finding] = of(await run(route, [{ name: "file", value: "june.txt" }]), "file_outside_folder");
    return finding?.evidence.excerpt;
  };

  it("the file of several systems, in any order and with any line ends", async () => {
    expect(await shown('NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.1\nPRETTY_NAME="Alpine Linux v3.20"\n')).toBe(
      "ID=alpine",
    );
    expect(await shown('PRETTY_NAME="Distroless"\r\nNAME="Debian GNU/Linux"\r\nID="debian"\r\n')).toBe('ID="debian"');
    expect(await shown("NAME=Fedora\nID=fedora")).toBe("ID=fedora");
    // After a line of the application's own, and on a page with a tag for each line.
    expect(await shown(`Report\n${OS_RELEASE}`)).toBe("ID=debian");
    expect(await shown("<p>NAME=Fedora<br>ID=fedora</p>", "text/html")).toBe("ID=fedora");
  });

  it("not one field alone, not a name that ends the same, not a sentence", async () => {
    for (const content of [
      "ID=fedora\n",
      "NAME=Fedora\n",
      "USER_ID=ana\nUSER_NAME=Ana\n",
      "the fields NAME=Fedora and ID=fedora are in it",
      "NAME=../../etc/os-release\nID=/etc/os-release",
    ])
      expect(await shown(content), content).toBeUndefined();
  });
});

describe("a value that names a file, after the review", () => {
  const download: Route = (params) => {
    const name = params.get("file") ?? "";
    const content = read(`/srv/reports/${name}`);
    return content === undefined ? none : text(content);
  };

  it("404 to a made-up name is no missing endpoint: a needed parameter without an example is tried", async () => {
    const A: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-a-1" };
    const asA: Route = (params, headers) =>
      headers.authorization === A.value ? download(params, headers) : json({ error: "sign in" }, 401);
    for (const query of [[{ name: "file", value: "1" }], [{ name: "file" }]]) {
      const open = await run(download, query);
      expect(of(open, "file_outside_folder")).toMatchObject([{ state: "confirmed" }]);
      expect(open.coverage).toMatchObject({ missing: 0, tested: 1 });
      const signed = await run(asA, query, { accounts: [A] });
      expect(of(signed, "file_outside_folder")).toMatchObject([{ state: "confirmed", evidence: { account: "A" } }]);
      expect(signed.coverage).toMatchObject({ missing: 0, accounts: { opened: 1 } });
    }
    // One that really is not there stays missing.
    const gone = await run(() => none, [{ name: "file" }]);
    expect([gone.coverage.missing, of(gone, "file_outside_folder")]).toEqual([1, []]);
  });

  it.each([
    ...["file", "fileName", "file_name", "filename", "file_path", "filepath", "imagePath", "templateName"],
    ...["template_name", "logFile", "log_file", "downloadFile", "docName", "document_name", "report_name", "pdf"],
    ...["path", "dir", "lang", "view"],
  ])("a parameter named %s says which file", async (name) => {
    const result = await run(() => json({ ok: true, id: 7 }), [{ name }]);
    expect(sent(result).filter((one) => one.includes("/os-release"))).toHaveLength(2);
  });

  it("a page that has a name, not one that has a number; not what a file only has", async () => {
    const asked = async (query: Parameters<typeof run>[1]) =>
      sent(await run(() => json({ ok: true, id: 7 }), query)).filter((one) => one.includes("/os-release")).length;
    expect(await asked([{ name: "page", value: "about" }])).toBe(2);
    for (const one of [{ name: "page", value: "2" }, { name: "page" }, { name: "file_size" }, { name: "user_name" }])
      expect(await asked([one]), one.name).toBe(0);
    // Two parameters of an endpoint at most.
    expect(await asked([{ name: "file" }, { name: "template" }, { name: "folder" }])).toBe(4);
  });

  it("quotes as JSON may write them, and lines that are indented", async () => {
    for (const body of [
      JSON.stringify({ content: OS_RELEASE }).replaceAll('\\"', "\\u0022"),
      JSON.stringify({ content: OS_RELEASE.replaceAll("\n", "\n    ") }),
    ]) {
      const route: Route = (params) =>
        /os-release$/.test(params.get("file") ?? "") ? { body } : json({ content: "" });
      expect(of(await run(route, [{ name: "file" }]), "file_outside_folder"), body).toHaveLength(1);
    }
  });

  it("a server that gives a file of its own for every name it does not know is no Finding", async () => {
    const standard: Route = (params) => text(params.get("file") === "june.txt" ? "June" : "NAME=default\nID=default\n");
    const result = await run(standard, [{ name: "file", value: "june.txt" }]);
    expect(of(result, "file_outside_folder")).toEqual([]);
  });

  it("an answer that did not come or cannot be read leaves the check inconclusive", async () => {
    const known = (name: string) => (name === "june.txt" ? text("June") : none);
    const strange = { ...text(OS_RELEASE), headers: { "content-type": "text/plain; charset=x" } };
    const routes: [string, (name: string) => FakeAnswer | null][] = [
      ["another charset", (name) => (name.startsWith("..") ? strange : known(name))],
      ["no answer", (name) => (name.startsWith("..") ? null : known(name))],
      // It shows the file, and does not answer the question that shows whether it always does.
      [
        "no comparison",
        (name) => (name === "airverse-probe" ? null : /os-release$/.test(name) ? text(OS_RELEASE) : known(name)),
      ],
    ];
    for (const [what, answer] of routes) {
      const result = await scan(
        (asked) => {
          const url = new URL(asked, "https://target.example");
          return url.pathname === "/v1/thing" ? answer(url.searchParams.get("file") ?? "june.txt") : none;
        },
        { endpoints: [{ path: "/v1/thing", query: [{ name: "file", value: "june.txt" }] }] },
      );
      expect(
        result.findings.filter((one) => one.class === "file_outside_folder"),
        what,
      ).toEqual([]);
      expect(result.state.checks.get("file_outside_folder"), what).toBe("inconclusive");
    }
  });
});

/** A template engine that knows one syntax: it does the multiplication. */
const template =
  (open: string, close: string) =>
  (source: string): string => {
    let done = source;
    for (let at = done.indexOf(open); at !== -1; at = done.indexOf(open, at + 1)) {
      const end = done.indexOf(close, at);
      const [, a, b] = /^\s*(\d+)\*(\d+)\s*$/.exec(done.slice(at + open.length, end)) ?? [];
      if (end !== -1 && a !== undefined)
        done = `${done.slice(0, at)}${Number(a) * Number(b)}${done.slice(end + close.length)}`;
    }
    return done;
  };

describe("a value that is run as a template (SC-20)", () => {
  it.each([
    ["{{", "}}"],
    ["${", "}"],
    ["<%=", "%>"],
    ["#{", "}"],
  ])("with %s … %s: found and confirmed, in a page and in JSON", async (open, close) => {
    const render = template(open, close);
    for (const wrap of [(said: string) => page(`<p>${said}</p>`), (said: string) => json({ greeting: said, id: 4 })]) {
      const result = await run(
        (params) => wrap(render(`Hello ${params.get("name")}!`)),
        [{ name: "name", value: "Ana" }],
      );
      expect(of(result, "template_evaluated")).toMatchObject([{ path: "/v1/thing", state: "confirmed" }]);
    }
  });

  it("no Finding where the value is repeated as text, encoded or not, and no request where it does not come back", async () => {
    const encode = (value: string) => value.replace(/[&<>"'{}$#%]/g, (c) => `&#${c.charCodeAt(0)};`);
    for (const route of [
      (params) => page(`<p>${params.get("name")}</p>`),
      (params) => page(`<p>${encode(params.get("name") ?? "")}</p>`),
      (params) => json({ greeting: `Hello ${params.get("name")}`, id: 4 }),
    ] satisfies Route[]) {
      const result = await run(route, [{ name: "name", value: "Ana" }]);
      expect(of(result, "template_evaluated")).toEqual([]);
      expect(sent(result).filter((one) => one.includes("29*31"))).toHaveLength(4);
    }
    // A quote as answers write it.
    for (const form of ["'", "&#39;", "&#039;", "&#x27;", "&apos;", "\\'", "\\u0027"]) {
      const result = await run(
        (params) => ({ body: `{"id":4,"said":"${(params.get("name") ?? "").replaceAll("'", form)}"}` }),
        [{ name: "name", value: "Ana" }],
      );
      expect(
        sent(result).filter((one) => one.includes("29*31")),
        form,
      ).toHaveLength(4);
    }
    const silent = await run(() => json({ id: 4, items: ["Ana"] }), [{ name: "name", value: "Ana" }]);
    expect(sent(silent).filter((one) => one.includes("29*31"))).toEqual([]);
    expect(silent.state.checks.has("template_evaluated")).toBe(false);
  });
});

const PEOPLE = [
  { id: 1, user: "ana", city: "Bandung" },
  { id: 2, user: "budi", city: "Medan" },
  { id: 3, user: "citra", city: "Jakarta" },
];
/** `user[$eq]=ana` as an object, the way `qs` and PHP read it. */
const nested = (params: URLSearchParams, name: string): string | Record<string, string> | undefined => {
  const plain = params.get(name);
  if (plain !== null) return plain;
  const inner = [...params].flatMap(([key, value]) =>
    key.startsWith(`${name}[`) && key.endsWith("]") ? [[key.slice(name.length + 1, -1), value]] : [],
  );
  return inner.length === 0 ? undefined : Object.fromEntries(inner);
};
/** What a document database finds; an operator it does not know is an error. */
const find = (filter: string | Record<string, string> | undefined) => {
  if (filter === undefined) return PEOPLE;
  if (typeof filter === "string") return PEOPLE.filter((one) => one.user === filter);
  const known: Record<string, (user: string, value: string) => boolean> = {
    $eq: (user, value) => user === value,
    $ne: (user, value) => user !== value,
  };
  if (Object.keys(filter).some((key) => known[key] === undefined)) return null;
  return PEOPLE.filter((one) => Object.entries(filter).every(([key, value]) => known[key]?.(one.user, value)));
};

describe("a parameter that takes the operators of a document database (SC-21)", () => {
  const list: Route = (params) => {
    const found = find(nested(params, "user"));
    return found === null ? json({ message: "Bad request" }, 400) : json({ items: found });
  };
  const query = [{ name: "user", example: "ana" }];

  it("is found and confirmed, and opens no record beside those of the plain request", async () => {
    const shown = new Set<number>();
    const result = await run((params, headers) => {
      const answer = list(params, headers);
      if ([...params.keys()].some((key) => key.includes("$")))
        for (const one of JSON.parse(answer.body as string).items ?? []) shown.add(one.id);
      return answer;
    }, query);
    expect(of(result, "operator_accepted")).toMatchObject([{ path: "/v1/thing", state: "confirmed" }]);
    expect([...shown]).toEqual([1]);
    expect(sent(result).join(" ")).not.toContain("$ne");
  });

  it("also where an unknown operator is a server error, or finds nothing", async () => {
    for (const status of [500, 200]) {
      const result = await run((params, headers) => {
        const answer = list(params, headers);
        return answer.status === 400 ? json({ items: [] }, status) : answer;
      }, query);
      expect(of(result, "operator_accepted"), `${status}`).toHaveLength(1);
    }
  });

  it("no Finding: the parameter is a text, is ignored, or is read whatever stands in the brackets", async () => {
    const routes: Route[] = [
      (params) => json({ items: find(params.get("user") ?? "[object Object]") }),
      (params) => json({ items: find(params.get("user") ?? undefined) }),
      (params) => {
        const value = nested(params, "user");
        return json({ items: find(typeof value === "object" ? Object.values(value)[0] : value) });
      },
      () => json({ items: PEOPLE }),
    ];
    for (const route of routes) expect(of(await run(route, query), "operator_accepted")).toEqual([]);
  });

  it("a server that fails on every value in brackets is no Finding, and the check says that it learned nothing", async () => {
    const result = await run((params, headers) => {
      const failed = [...params.keys()].some((key) => key.includes("["));
      return failed ? json({ message: "Internal server error" }, 500) : list(params, headers);
    }, query);
    expect(of(result, "operator_accepted")).toEqual([]);
    expect(result.state.checks.get("operator_accepted")).toBe("inconclusive");
  });

  it("also where the database refuses a value of another kind with a server error", async () => {
    for (const value of ["64b7f0c2a1d3e4f5a6b7c8d9", "9.5", "2026-12-01", "true"]) {
      const result = await run(
        (params) => {
          const filter = nested(params, "at");
          const [operator, asked] = typeof filter === "object" ? (Object.entries(filter)[0] ?? []) : ["$eq", filter];
          if (operator !== "$eq" || (asked !== undefined && /airverse|[a-z]{5}/.test(asked)))
            return json({ message: "Internal server error" }, 500);
          return json({ items: asked === undefined || asked === value ? PEOPLE.slice(0, 1) : [] });
        },
        [{ name: "at", value }],
      );
      expect(of(result, "operator_accepted"), value).toMatchObject([{ state: "confirmed" }]);
    }
  });

  it("an operator that brings the target down is sent once, and proves nothing (D-478)", async () => {
    for (const down of [json({}, 502), json({}, 503), null]) {
      const result = await scan(
        (asked) => {
          const url = new URL(asked, "https://target.example");
          if (url.pathname !== "/v1/thing") return none;
          const found = find(nested(url.searchParams, "user"));
          return found === null ? down : json({ items: found });
        },
        { endpoints: [{ path: "/v1/thing", query }] },
      );
      expect(result.targets.filter((one) => one.includes("airverse%5D"))).toHaveLength(1);
      expect(result.findings.filter((one) => one.class === "operator_accepted")).toEqual([]);
      expect(result.state.checks.get("operator_accepted")).toBe("inconclusive");
    }
  });

  it("one Finding for an endpoint: its other parameters are not tried after it", async () => {
    const result = await run(list, [...query, { name: "city", example: "Bandung" }]);
    expect(of(result, "operator_accepted")).toHaveLength(1);
    expect(sent(result).filter((one) => one.includes("city[$"))).toEqual([]);
  });

  it("a number is tried with a number, a name that would be too long and one without a value not at all", async () => {
    const result = await run(
      () => json({ items: PEOPLE }),
      [{ name: "age", value: "31" }, { name: "x".repeat(60), value: "ana" }, { name: "sort" }],
    );
    const tried = sent(result).filter((one) => one.includes("[$"));
    expect(tried.length).toBeGreaterThan(0);
    for (const one of tried) expect(one).toMatch(/[?&]age\[\$(?:eq|airverse)\]=(?:31|987654321)(?:&|$)/);
    expect(result.rows.filter((row) => row.outcome === "refused")).toEqual([]);
  });
});

describe("the three together", () => {
  it("are tested as account A where only A is let in", async () => {
    const A: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-a-1" };
    const render = template("{{", "}}");
    const routes: [string, string, string, Route][] = [
      [
        "file_outside_folder",
        "file",
        "june.txt",
        (params) => json({ content: read(`/srv/reports/${params.get("file")}`) ?? "" }),
      ],
      ["template_evaluated", "name", "Ana", (params) => json({ greeting: render(`Hello ${params.get("name")}`) })],
      [
        "operator_accepted",
        "user",
        "ana",
        (params) => {
          const found = find(nested(params, "user"));
          return found === null ? json({ message: "Internal server error" }, 500) : json({ items: found });
        },
      ],
    ];
    for (const [name, parameter, value, route] of routes) {
      const result = await run(
        (params, headers) =>
          headers.authorization === A.value ? route(params, headers) : json({ error: "sign in" }, 401),
        [{ name: parameter, value }],
        { accounts: [A] },
      );
      const [finding] = of(result, name);
      expect(finding, name).toMatchObject({ state: "confirmed", evidence: { account: "A" } });
    }
  });

  it("send nothing at passive, and nothing where the Rules allow no query", async () => {
    const route: Route = (params) => json({ id: 1, said: params.get("file") });
    for (const options of [{ intensity: "passive" }, { queries: "none" }] satisfies ScanOptions[]) {
      const result = await run(route, [{ name: "file", value: "june.txt" }], options);
      expect(sent(result).join(" ")).not.toMatch(/etc|29\*31|\$/);
    }
  });
});
