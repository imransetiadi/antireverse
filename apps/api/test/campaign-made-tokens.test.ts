import { createHmac } from "node:crypto";
import type { CampaignAccount, CampaignAccountUse } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { createCredentials } from "../src/campaign/credentials.ts";
import { KNOWN_SECRETS } from "../src/campaign/known-secrets.ts";
import { tokenMaker } from "../src/campaign/made-tokens.ts";

// Slice 63: the tokens that the scanner writes itself, to see whether a target accepts what nobody signed, or what is
// signed with a secret from a tutorial. They say what the token of test account A says, and nothing else.

const b64 = (text: string | Buffer) => Buffer.from(text).toString("base64url");
const CLAIMS = '{"sub":"user-a","role":"buyer","exp":1893456000}';
const OWN = "c0rrect-h0rse-battery-staple-7391";
const digests = { HS256: "sha256", HS384: "sha384", HS512: "sha512" } as const;
type Alg = keyof typeof digests;
const sign = (said: string, secret: string | Buffer, alg: Alg = "HS256") =>
  createHmac(digests[alg], secret).update(said).digest("base64url");
const tokenOf = (secret: string | Buffer, alg: Alg = "HS256", head = `{"alg":"${alg}","typ":"JWT"}`, claims = CLAIMS) =>
  `${b64(head)}.${b64(claims)}.${sign(`${b64(head)}.${b64(claims)}`, secret, alg)}`;

/** What the scanner knows of what signed a token. */
const signedBy = (text: string) => {
  const maker = tokenMaker(text);
  return maker === null ? null : maker.word !== null ? "known" : maker.ownSecret ? "other" : null;
};
const UNSIGNED = ["unsigned", "unsigned_mixed", "signature_removed"] as const satisfies readonly CampaignAccountUse[];
const MADE = [...UNSIGNED, "known_secret"] as const;
const bearer = (value: string): CampaignAccount => ({ header: "authorization", value: `Bearer ${value}` });
const valuesOf = (account: CampaignAccount) => {
  const credentials = createCredentials([account]);
  return Object.fromEntries(MADE.map((use) => [use, credentials.header(use)?.[1] ?? null])) as Record<
    (typeof MADE)[number],
    string | null
  >;
};
const partsOf = (value: string | null) => {
  const token = (value as string).replace(/^Bearer /, "").split(".");
  const [head = "", claims = "", signature = ""] = token;
  expect(token).toHaveLength(3);
  return { head: Buffer.from(head, "base64url").toString(), claims, signature };
};

describe("a token without a signature (D-510)", () => {
  it("says so in its header, in small and in mixed letters, or keeps the header of A", () => {
    const made = valuesOf(bearer(tokenOf(OWN)));
    expect(partsOf(made.unsigned)).toEqual({ head: '{"alg":"none","typ":"JWT"}', claims: b64(CLAIMS), signature: "" });
    expect(partsOf(made.unsigned_mixed).head).toBe('{"alg":"nOnE","typ":"JWT"}');
    expect(partsOf(made.signature_removed)).toEqual({
      head: '{"alg":"HS256","typ":"JWT"}',
      claims: b64(CLAIMS),
      signature: "",
    });
  });

  it("says what A's token says, byte for byte (D-511)", () => {
    // Spaces, an order and characters that a second writing would change.
    const claims = '{ "sub" : "\\u0061", "n":1.0,\n"sub2":"ü" }';
    const made = valuesOf(bearer(tokenOf("secret", "HS256", undefined, claims)));
    for (const use of MADE) expect(partsOf(made[use]).claims, use).toBe(b64(claims));
  });

  it("is made of every token that says how it is signed, whatever the way", () => {
    const head = '{"kid":"k-1","alg":"RS256","typ":"at+jwt"}';
    const signature = "mAdEuPsIgNaTuRe0123456789abcdefghijklmnopqr".repeat(8);
    const made = valuesOf(bearer(`${b64(head)}.${b64(CLAIMS)}.${signature}`));
    expect(partsOf(made.unsigned).head).toBe('{"kid":"k-1","alg":"none","typ":"at+jwt"}');
    expect(partsOf(made.signature_removed).head).toBe(head);
    expect(made.known_secret).toBeNull();
  });

  it("of a token that has no signature either there are other ones that say the same, and none is A's own", () => {
    for (const [alg, others] of [
      ["none", { unsigned: '{"alg":"none", "typ":"JWT" }', unsigned_mixed: '{"alg":"nOnE","typ":"JWT"}' }],
      ["None", { unsigned: '{"alg":"none","typ":"JWT"}', unsigned_mixed: '{"alg":"nOnE","typ":"JWT"}' }],
    ] as const) {
      const head = `{"alg":"${alg}", "typ":"JWT"}`;
      const given = `${b64(head)}.${b64(CLAIMS)}.`;
      const made = valuesOf(bearer(given));
      expect(partsOf(made.unsigned).head, alg).toBe(others.unsigned);
      expect(partsOf(made.unsigned_mixed).head, alg).toBe(others.unsigned_mixed);
      expect([made.signature_removed, made.known_secret]).toEqual([null, null]);
      for (const use of ["unsigned", "unsigned_mixed"] as const)
        expect(partsOf(made[use])).toMatchObject({ claims: b64(CLAIMS), signature: "" });
    }
    // One that says it is signed, and is not, is no token of A's.
    expect(valuesOf(bearer(`${b64('{"alg":"HS256"}')}.${b64(CLAIMS)}.`)).unsigned).toBeNull();
  });

  it("there is none of what is no such token", () => {
    const five = `${b64('{"alg":"dir","enc":"A256GCM"}')}..${"a".repeat(16)}.${"b".repeat(40)}.${"c".repeat(22)}`;
    for (const value of [
      "made-up-token-of-a-1",
      "aaaaaaaaaaaa.bbbbbbbbbbbb.cccccccccccccccccc",
      `${b64("[1,2,3,4,5]")}.${b64(CLAIMS)}.${"c".repeat(43)}`,
      `${b64('{"typ":"JWT"}')}.${b64(CLAIMS)}.${"c".repeat(43)}`,
      `${b64('{"alg":7,"typ":"JWT"}')}.${b64(CLAIMS)}.${"c".repeat(43)}`,
      five,
    ])
      expect(valuesOf(bearer(value)), value).toEqual({
        unsigned: null,
        unsigned_mixed: null,
        signature_removed: null,
        known_secret: null,
      });
    const basic = Buffer.from("tester:made-up-password").toString("base64");
    expect(valuesOf({ header: "authorization", value: `Basic ${basic}` }).unsigned).toBeNull();
  });
});

describe("a token signed with a well-known secret (D-510)", () => {
  it("is there when A's was signed with one, by each of the three ways", () => {
    for (const alg of ["HS256", "HS384", "HS512"] as const) {
      const given = tokenOf("your-256-bit-secret", alg);
      const made = valuesOf(bearer(given)).known_secret;
      expect(made, alg).not.toBe(`Bearer ${given}`);
      const { head, claims, signature } = partsOf(made);
      // The same header to whoever reads it, and other bytes: a token that the target never gave out.
      expect(JSON.parse(head)).toEqual({ alg, typ: "JWT" });
      expect(claims).toBe(b64(CLAIMS));
      expect(signature).toBe(sign(`${b64(head)}.${claims}`, "your-256-bit-secret", alg));
      expect(signature).not.toBe(given.split(".")[2]);
    }
  });

  it("is not there when A's was signed with a secret of its own", () => {
    expect(valuesOf(bearer(tokenOf(OWN))).known_secret).toBeNull();
  });

  it("knows a secret that is written in Base64, as Java's examples do", () => {
    const secret = "404E635266556A586E3272357538782F413F4428472B4B6250645367566B5970";
    const key = Buffer.from(secret, "base64");
    const made = partsOf(valuesOf(bearer(tokenOf(key))).known_secret);
    expect(made.signature).toBe(sign(`${b64(made.head)}.${made.claims}`, key));
    expect(signedBy(tokenOf(Buffer.from("supersecret", "base64")))).toBe("known");
    // An old Java library leaves out what does not fill the last four characters.
    expect(signedBy(tokenOf(Buffer.from("secr", "base64")))).toBe("known");
  });

  it("knows the secret that is missing: empty, or the word that a program writes for nothing", () => {
    for (const secret of ["", "undefined", "null"]) expect(signedBy(tokenOf(secret)), secret).toBe("known");
  });

  it("knows about 160, each once, and none by which a signature could be right by chance", () => {
    expect(KNOWN_SECRETS.length).toBeGreaterThanOrEqual(100);
    expect(KNOWN_SECRETS.length).toBeLessThanOrEqual(200);
    expect(new Set(KNOWN_SECRETS).size).toBe(KNOWN_SECRETS.length);
    for (const secret of KNOWN_SECRETS) expect(signedBy(tokenOf(secret)), secret).toBe("known");
    // The signature decides, not the header: another way to sign is another signature.
    const [head, claims] = tokenOf("secret").split(".") as [string, string];
    expect(signedBy(`${head}.${claims}.${sign(`${head}.${claims}`, "secret", "HS512")}`)).toBe("other");
  });
});

describe("tokens in a cookie", () => {
  it("the token is made up, and every other value that may be a session is changed", () => {
    const value = `sid=aabbccdd11; theme=dark; jwt=${tokenOf("secret")}`;
    const made = valuesOf({ header: "cookie", value });
    for (const use of MADE) {
      const [sid, theme, jwt] = (made[use] as string).split("; ") as [string, string, string];
      expect(sid, use).toMatch(/^sid=[a-z]{8}\d{2}$/);
      expect(sid, use).not.toBe("sid=aabbccdd11");
      expect(theme).toBe("theme=dark");
      expect(partsOf(jwt.slice(4)).claims).toBe(b64(CLAIMS));
      expect(jwt.slice(4)).not.toBe(tokenOf("secret"));
    }
  });

  it("of two tokens the one with a secret of its own is changed where the other is signed", () => {
    const value = `access=${tokenOf("secret")}; refresh=${tokenOf(OWN)}`;
    const made = valuesOf({ header: "cookie", value });
    expect(made.known_secret).not.toContain(tokenOf(OWN).split(".")[2]);
    const [access, refresh] = (made.known_secret as string).split("; ").map((pair) => pair.split("=")[1] as string);
    const { head, claims, signature } = partsOf(access as string);
    expect(signature).toBe(sign(`${b64(head)}.${claims}`, "secret"));
    expect(partsOf(refresh as string).signature).toHaveLength(43);
  });

  it("there is none where a value that may be the session cannot be changed (D-394)", () => {
    expect(valuesOf({ header: "cookie", value: `sid=x91ab7; jwt=${tokenOf("secret")}` })).toEqual({
      unsigned: null,
      unsigned_mixed: null,
      signature_removed: null,
      known_secret: null,
    });
  });
});

describe("what is known and kept of them", () => {
  it("what a Campaign is told: which tokens there are, and whether a secret of its own signs", () => {
    const known = (value: string, header = "authorization") => createCredentials([{ header, value }]).given();
    expect(known(`Bearer ${tokenOf("secret")}`)).toEqual({
      given: 1,
      changed: true,
      header: "authorization",
      tokens: ["unsigned", "unsigned_mixed", "signature_removed", "known_secret"],
      alone: true,
      ownSecret: false,
    });
    expect(known(tokenOf(OWN))).toMatchObject({ tokens: UNSIGNED, ownSecret: true });
    const pair = tokenOf(OWN).replace(b64('{"alg":"HS256"'), b64('{"alg":"RS256"'));
    expect(known(pair)).toMatchObject({ tokens: UNSIGNED, ownSecret: false });
    expect(known(`${b64('{"alg":"none"}')}.${b64(CLAIMS)}.`)).toMatchObject({
      tokens: ["unsigned", "unsigned_mixed"],
      ownSecret: false,
    });
    expect(known("made-up-token-of-a-1")).toMatchObject({ changed: true, tokens: [], ownSecret: false });
  });

  it("…and whether another value was changed with the token: a refusal then says nothing of it", () => {
    const alone = (value: string) => createCredentials([{ header: "cookie", value }]).given().alone;
    expect(alone(`theme=dark; jwt=${tokenOf(OWN)}`)).toBe(true);
    expect(alone(`access=${tokenOf(OWN)}; refresh=${tokenOf(OWN, "HS512")}`)).toBe(true);
    expect(alone(`sid=aabbccdd11; jwt=${tokenOf(OWN)}`)).toBe(false);
    // The well-known secret signs one of them, and the other one is changed.
    expect(alone(`access=${tokenOf("secret")}; refresh=${tokenOf(OWN)}`)).toBe(false);
  });

  it("a well-known secret that is long enough to be told from other words is masked as well", () => {
    const masked = (secret: string, text: string) =>
      createCredentials([bearer(tokenOf(secret))])
        .mask(Buffer.from(text))
        .toString();
    const shown = "at verify (/srv/app/auth.js:12:7) secret=your-256-bit-secret";
    expect(masked("your-256-bit-secret", shown)).toBe("at verify (/srv/app/auth.js:12:7) secret=[credential]");
    expect(masked(OWN, shown)).toBe(shown);
    // A name of a field that says what stands there: without it no check would find the field.
    expect(masked("password", '{"password":"x"}')).toBe('{"password":"x"}');
  });

  it("they are masked in an answer, and gone once dropped", () => {
    const credentials = createCredentials([bearer(tokenOf("secret"))]);
    for (const use of MADE) {
      const value = credentials.header(use)?.[1] as string;
      const { claims, signature } = partsOf(value);
      const said = credentials.mask(Buffer.from(`{"you":"${value}"}`)).toString();
      expect(said, use).not.toContain(claims);
      if (signature !== "") expect(said, use).not.toContain(signature);
    }
    expect(JSON.stringify(credentials)).not.toContain("secret");
    credentials.drop();
    for (const use of MADE) expect(credentials.header(use)).toBeNull();
  });

  it("only account A's: B is what A is compared with", () => {
    const credentials = createCredentials([bearer("made-up-token-of-a-1"), bearer(tokenOf("secret"))]);
    for (const use of MADE) expect(credentials.header(use), use).toBeNull();
  });
});
