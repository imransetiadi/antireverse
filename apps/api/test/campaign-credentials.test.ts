import type { CampaignAccount } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { CREDENTIAL_MASK, createCredentials } from "../src/campaign/credentials.ts";

// Slice 55: what holds the credentials of a Campaign's test accounts for its gate. It gives the header of one account,
// a changed copy that is not valid, and it takes the values out of whatever the target answers.

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "user-a" })}.${"mAdEuPsIgNaTuRe0123456789abcdefghijklmnopqr"}`;
const bearer = (value: string): CampaignAccount => ({ header: "authorization", value: `Bearer ${value}` });

describe("the header of an account", () => {
  it("is the one that was given, and none for an account that was not", () => {
    const one = createCredentials([bearer("made-up-of-a")]);
    expect(one.names).toEqual(["A"]);
    expect(one.header("A")).toEqual(["authorization", "Bearer made-up-of-a"]);
    expect(one.header("B")).toBeNull();
    const two = createCredentials([bearer("made-up-of-a"), { header: "cookie", value: "sid=made-up-of-b" }]);
    expect(two.names).toEqual(["A", "B"]);
    expect(two.header("B")).toEqual(["cookie", "sid=made-up-of-b"]);
  });

  it("once dropped, nothing is left to give", () => {
    const credentials = createCredentials([bearer("made-up-of-a")]);
    credentials.drop();
    expect(credentials.header("A")).toBeNull();
    expect(credentials.header("changed")).toBeNull();
    expect(JSON.stringify(credentials)).not.toContain("made-up");
  });

  it("is not in what the object shows of itself", () => {
    const credentials = createCredentials([bearer("made-up-of-a")]);
    expect(JSON.stringify(credentials)).not.toContain("made-up");
    expect(Object.values(credentials).filter((value) => typeof value === "string")).toEqual([]);
  });
});

describe("the changed copy (D-394)", () => {
  const changed = (account: CampaignAccount) => createCredentials([account]).header("changed")?.[1] ?? null;

  it("of a JWT keeps everything but the signature, which is of the same length and another", () => {
    const value = changed(bearer(JWT)) as string;
    const [scheme, token] = value.split(" ") as [string, string];
    expect(scheme).toBe("Bearer");
    const [head, body, signature] = token.split(".") as [string, string, string];
    expect(`${head}.${body}`).toBe(JWT.split(".").slice(0, 2).join("."));
    expect(signature).not.toBe(JWT.split(".")[2]);
    expect(signature).toHaveLength((JWT.split(".")[2] as string).length);
    // The last character of a signature may hold unused bits: more than that differs.
    expect([...signature].filter((c, i) => c !== (JWT.split(".")[2] as string)[i]).length).toBeGreaterThan(10);
  });

  it("of a token or a key is a random one of the same shape", () => {
    for (const [account, shape] of [
      [bearer("aB3xY9kLm2Qw"), /^Bearer [a-z][A-Z]\d[a-z][A-Z]\d[a-z][A-Z][a-z]\d[A-Z][a-z]$/],
      [{ header: "x-api-key", value: "ky_test_00112233aabb" }, /^[a-z]{2}_[a-z]{4}_\d{8}[a-z]{4}$/],
    ] as const) {
      const value = changed(account);
      expect(value).toMatch(shape);
      expect(value).not.toBe(account.value);
    }
  });

  it("of cookies changes every value that may be a session and keeps their names and attributes", () => {
    const value = changed({ header: "cookie", value: `sid=aabbccdd11; theme=dark; jwt=${JWT}` }) as string;
    expect(value).toMatch(/^sid=[a-z]{8}\d{2}; theme=dark; jwt=/);
    expect(value).not.toContain("aabbccdd11");
    expect(value).toContain(JWT.split(".")[1] as string);
    expect(value).not.toContain(JWT);
  });

  it("there is none of a password: HTTP Basic, or a value that holds nothing to change", () => {
    expect(
      changed({ header: "authorization", value: `Basic ${Buffer.from("a:made-up").toString("base64")}` }),
    ).toBeNull();
    expect(changed({ header: "authorization", value: 'Digest username="a", response="x"' })).toBeNull();
    expect(changed({ header: "x-api-key", value: "----____" })).toBeNull();
    expect(changed({ header: "cookie", value: "a=b; c=d1" })).toBeNull();
  });

  it("nor of cookies of which one that may be the session stays as it is", () => {
    // Seen by the independent review: `_ga` alone was changed, and the valid session called an unchecked one.
    expect(changed({ header: "cookie", value: "sid=x91ab7; _ga=GA1.2.1234567890.1234567890" })).toBeNull();
    expect(changed({ header: "cookie", value: "u=10021; _ga=GA1.2.1234567890.1234567890" })).toBeNull();
    expect(changed({ header: "cookie", value: "sid=aabbccdd11; theme=dark; lang=en-US; seen=1" })).not.toBeNull();
  });
});

describe("what a target answers", () => {
  const credentials = createCredentials([
    bearer("made/up+token-of-a=="),
    { header: "cookie", value: "sid=made-up-session-b; theme=dark" },
  ]);
  const clean = (text: string) => credentials.mask(Buffer.from(text)).toString();

  it("comes without the credentials, whole or only the token, however it is written", () => {
    for (const said of [
      "Bearer made/up+token-of-a==",
      "made/up+token-of-a==",
      "made\\/up+token-of-a==",
      "made%2Fup%2Btoken-of-a%3D%3D",
      "made%2fup%2btoken-of-a%3d%3d",
      "made/up&#43;token-of-a==",
      Buffer.from("made/up+token-of-a==").toString("base64"),
      "sid=made-up-session-b; theme=dark",
      "made-up-session-b",
    ]) {
      const text = clean(`{"you":"${said}","n":1}`);
      expect(text, said).toMatch(/^\{"you":"[^"]*"/);
      expect(text, said).toContain(CREDENTIAL_MASK);
      expect(text, said).not.toMatch(/token-of-a|session-b|bWFkZS91c/);
    }
  });

  it("a changed copy that comes back is masked too", () => {
    const value = credentials.header("changed")?.[1] as string;
    expect(clean(`<p>${value}</p>`)).not.toContain(value.split(" ")[1] as string);
  });

  it("the password of HTTP Basic is masked, also when it is decoded", () => {
    const basic = createCredentials([
      { header: "authorization", value: `Basic ${Buffer.from("tester:made-up-password").toString("base64")}` },
    ]);
    expect(basic.mask(Buffer.from("user tester, password made-up-password")).toString()).toBe(
      `user tester, password ${CREDENTIAL_MASK}`,
    );
  });

  it("the beginning of one, where the answer was cut, goes too", () => {
    expect(clean('{"token":"made/up+token-')).toBe(`{"token":"${CREDENTIAL_MASK}`);
    // Fewer than eight characters say nothing.
    expect(clean('{"token":"made/up')).toBe('{"token":"made/up');
  });

  it("in the ways that frameworks and pages write it, in small or capital letters", () => {
    const uuid = "3f2b8c1e-9a47-4d06-b5c3-71e0d2a94f68";
    const basic = (text: string, encoding: BufferEncoding = "utf8") =>
      `Basic ${Buffer.from(text, encoding).toString("base64")}`;
    for (const [account, said] of [
      [{ header: "x-api-key", value: uuid }, uuid.toUpperCase()],
      [{ header: "x-api-key", value: uuid }, uuid.replaceAll("-", "")],
      [{ header: "cookie", value: `connect.sid=s%3A${uuid}.c2lnbmF0dXJl%2Bx1` }, uuid],
      [{ header: "cookie", value: `connect.sid=s%3A${uuid}.c2lnbmF0dXJl%2Bx1` }, `s:${uuid}.c2lnbmF0dXJl+x1`],
      [{ header: "authorization", value: 'Token token="k3J9x0Lq2Zt7", nonce="def"' }, "k3J9x0Lq2Zt7"],
      [{ header: "authorization", value: 'Token token="k3J9x0Lq"' }, "k3J9x0Lq"],
      [bearer("17|k3J9x0Lq2Zt7Yw5Rb8"), "k3J9x0Lq2Zt7Yw5Rb8"],
      [{ header: "cookie", value: 'sid="k3J9x0Lq2Z"' }, "k3J9x0Lq2Z"],
      [bearer("ab+cd/ef=gh12"), "ab\\u002Bcd\\u002fef\\u003dgh12"],
      [bearer("ab+cd/ef=gh12"), "ab&#x2B;cd&#x2f;ef&#61;gh12"],
      [bearer("ab+cd/ef=gh12"), "ab%252Bcd%252Fef%253Dgh12"],
      [bearer("ab+cd/ef=gh12"), "AB+CD\\/EF=GH12"],
      [{ header: "authorization", value: basic("tester:pässwörd&1") }, "p\\u00e4ssw\\u00f6rd&amp;1"],
      [{ header: "authorization", value: basic("tester:pässwörd&1") }, Buffer.from("pässwörd&1").toString("latin1")],
      [{ header: "authorization", value: basic("tester:pässwörd&1", "latin1") }, "p\\u00e4ssw\\u00f6rd\\u00261"],
    ] as const) {
      const text = createCredentials([account]).mask(Buffer.from(`{"at":"/v1/open/${said}/x","n":1}`, "latin1"));
      expect(text.toString(), said).toBe(`{"at":"/v1/open/${CREDENTIAL_MASK}/x","n":1}`);
    }
  });

  it("a part of it as well: cut by the target, or in two segments of a path", () => {
    const one = createCredentials([bearer("k3J9x0Lq2Zt7Yw5Rb8Hc1Vn4")]);
    const said = (text: string) => one.mask(Buffer.from(text)).toString();
    expect(said("Invalid token k3J9x0Lq2Zt7Yw5...")).toBe(`Invalid token ${CREDENTIAL_MASK}...`);
    expect(said("/v1/k3J9x0Lq2Zt7/Yw5Rb8Hc1Vn4/x")).toBe(`/v1/${CREDENTIAL_MASK}/${CREDENTIAL_MASK}/x`);
  });

  it("what a JWT says of its signature is no secret; the rest is", () => {
    const [head, body, signature] = JWT.split(".") as [string, string, string];
    const text = createCredentials([bearer(JWT)])
      .mask(Buffer.from(`${JWT} ${head} ${body} ${signature}`))
      .toString();
    expect(text).toBe(`${head}.${CREDENTIAL_MASK} ${head} ${CREDENTIAL_MASK} ${CREDENTIAL_MASK}`);
  });

  it("ordinary words of a cookie stay: they are in the addresses of the application", () => {
    const one = createCredentials([{ header: "cookie", value: "role=customer; sid=x91ab7c02f; plan=enterprise" }]);
    expect(one.mask(Buffer.from('["/v1/customers","/v1/enterprise","x91ab7c02f"]')).toString()).toBe(
      `["/v1/customers","/v1/enterprise","${CREDENTIAL_MASK}"]`,
    );
  });

  it("everything else stays byte for byte, text or not", () => {
    const bytes = Buffer.from([0, 255, 1, 128, 200, 10, 13, 65]);
    expect(credentials.mask(bytes).equals(bytes)).toBe(true);
    const text = '{"theme":"dark","name":"Müller 東京","note":"made up"}';
    expect(clean(text)).toBe(text);
  });

  it("its headers as well, one value or many", () => {
    expect(
      credentials.maskHeaders({
        location: "/next?token=made%2Fup%2Btoken-of-a%3D%3D",
        "set-cookie": ["sid=made-up-session-b; Path=/", "theme=dark"],
        "content-type": "text/plain",
        missing: undefined,
      }),
    ).toEqual({
      location: `/next?token=${CREDENTIAL_MASK}`,
      "set-cookie": [`sid=${CREDENTIAL_MASK}; Path=/`, "theme=dark"],
      "content-type": "text/plain",
      missing: undefined,
    });
  });
});
