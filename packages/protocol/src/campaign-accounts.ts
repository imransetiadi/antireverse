// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { deepFreeze } from "./shared.ts";

// The test accounts of a scanner Campaign (slice 55): what its creator may give. An account is one request header of
// the target that signs in, and its value. The value goes from the launch to the request gate and nowhere else: the
// database, the log, the audit trail and every answer of the API hold the names of this file and the header's.

/** The accounts of one Campaign, in the order they are given: A is tested as, B is what A is compared with. */
export const CAMPAIGN_ACCOUNT_NAMES = ["A", "B"] as const;
export type CampaignAccountName = (typeof CAMPAIGN_ACCOUNT_NAMES)[number];

/**
 * Tokens that Airverse writes itself (slice 63): they say what A's token says, and nobody signed them — in small or
 * in mixed letters, or with A's own header — or a well-known secret did.
 */
export const MADE_TOKEN_USES = ["unsigned", "unsigned_mixed", "signature_removed", "known_secret"] as const;
export type MadeTokenUse = (typeof MADE_TOKEN_USES)[number];

/**
 * As whom a request went out: one of the accounts, `changed`: with a copy of A's credential that is not valid, or
 * with a token that Airverse wrote.
 */
export const CAMPAIGN_ACCOUNT_USES = [...CAMPAIGN_ACCOUNT_NAMES, "changed", ...MADE_TOKEN_USES] as const;
export type CampaignAccountUse = (typeof CAMPAIGN_ACCOUNT_USES)[number];

export const CAMPAIGN_ACCOUNT_LIMITS = deepFreeze({
  headerMax: 64,
  /** A shorter value could not be masked in an answer without taking other text for it. */
  valueMin: 8,
  valueMax: 4096,
} as const);

const HEADER = /^[a-z0-9]{1,24}(?:-[a-z0-9]{1,24})*$/;
/** More digits than the name of a header has: a key that was given in the field for the name. */
const DIGITS_MANY = /(?:\d[^\d]*){4}/;
const SIGNS_IN = /key|token|auth|session|jwt/;
/** Headers that say something else, although a word of them fits: of a connection, of a proxy, of ours. */
const OTHER = /^(?:proxy-|sec-|x-forwarded-|x-airverse-|www-)|^idempotency-key$/;

/** The name of a header that signs in, as it is sent (lower case), or null: any other header is not taken. */
export function campaignAccountHeader(name: string): string | null {
  if (typeof name !== "string" || name.length > CAMPAIGN_ACCOUNT_LIMITS.headerMax) return null;
  const header = name.toLowerCase();
  if (header === "cookie") return header;
  return HEADER.test(header) && SIGNS_IN.test(header) && !OTHER.test(header) && !DIGITS_MANY.test(header)
    ? header
    : null;
}
/** Values that are the name of such a header: the two fields were swapped. */
const HEADER_NAME = /^(?:authorization|cookie|api-?key|(?:x|ocp)(?:-[a-z]+)+)$/i;

/** `Bearer …`, `Basic …`: the name of a scheme and what it is given. */
export const CREDENTIAL_SCHEME = /^([A-Za-z][\w-]{1,20}) +(\S.*)$/;
const COOKIE_NAME = /sess|sid|token|auth|jwt|key|secret|remember|identity|csrf|xsrf|ticket/i;
const WORD = /^[a-z]{1,14}$/i;
const WORDS = /^[a-z]{1,14}(?:[-_. ][a-z]{1,14})*$/i;
const looksRandom = (text: string): boolean =>
  text.length >= CAMPAIGN_ACCOUNT_LIMITS.valueMin &&
  ((/[a-z]/i.test(text) && /\d/.test(text)) || (text.length >= 16 && !WORDS.test(text)));
/** The user name and the password of HTTP Basic, one character for a byte, or null: it is none. */
function basicOf(token: string): { user: string; password: string } | null {
  try {
    const text = atob(token);
    const at = text.indexOf(":");
    return { user: at === -1 ? "" : text.slice(0, at), password: text.slice(at + 1) };
  } catch {
    return null;
  }
}

export const cookiesOf = (value: string): { name: string; value: string }[] =>
  value.split(/; */).map((pair) => {
    const at = pair.indexOf("=");
    return at === -1 ? { name: pair, value: "" } : { name: pair.slice(0, at), value: pair.slice(at + 1) };
  });

/** What a parameter such as `token="…"` is given, or nothing: it is none. */
const givenIn = (parameter: string): string => {
  const at = parameter.indexOf("=");
  return at === -1 ? "" : parameter.slice(at + 1).replaceAll('"', "");
};

/**
 * What of a value signs in, and must not be seen in an answer: a token without its scheme, the password in HTTP Basic,
 * the cookies that may be a session — not `role=customer`, a word that the application's addresses hold too.
 * `short`: a part of it has fewer characters than can be told from other text (D-396).
 */
export function campaignSecrets(header: string, value: string): { secrets: string[]; short: boolean } {
  const min = CAMPAIGN_ACCOUNT_LIMITS.valueMin;
  if (header === "cookie") {
    const cookies = cookiesOf(value);
    const long = cookies.filter((cookie) => cookie.value.length >= min);
    const named = long.filter((cookie) => COOKIE_NAME.test(cookie.name));
    const strong = [
      ...new Set([
        ...named.filter((cookie) => !WORD.test(cookie.value)),
        ...long.filter((cookie) => looksRandom(cookie.value)),
      ]),
    ];
    const taken = [strong, named, long].find((some) => some.length > 0) ?? [];
    // `auth=true` and `remember=1` are no session.
    const short = cookies.some(
      (cookie) => cookie.value.length < min && COOKIE_NAME.test(cookie.name) && !/^(?:[a-z]*|\d)$/i.test(cookie.value),
    );
    return { secrets: taken.map((cookie) => cookie.value), short: short || taken.length === 0 };
  }
  const scheme = CREDENTIAL_SCHEME.exec(value);
  if (scheme === null) return { secrets: [value], short: value.length < min };
  const token = scheme[2] as string;
  const basic = /^basic$/i.test(scheme[1] as string) ? basicOf(token) : null;
  if (basic === null) {
    // `Token token="…"`: of parameters the longest is the credential.
    const longest = token.includes('="')
      ? token.split(/[,;\s]/).reduce((most, one) => Math.max(most, givenIn(one).length), 0)
      : token.length;
    return { secrets: [token], short: longest < min };
  }
  // A key as the user name, with nothing or a letter as the password.
  const key = basic.password.length < 2 && /^(?=.*\d)[^@]{16,}$/.test(basic.user);
  const secret = key ? basic.user : basic.password;
  return { secrets: [token, secret].filter((one) => one.length >= min), short: secret.length < min };
}

/** One line of visible ASCII, with spaces inside it only. */
const VALUE = /^[\x21-\x7e][\x20-\x7e]*[\x21-\x7e]$/;
const COOKIE_PAIR = /^[^\s=;]+=/;

/** One account of a launch. No message repeats what was given. */
export const CampaignAccountSchema = z
  .object({
    header: z.string().transform((name, context) => {
      const header = campaignAccountHeader(name);
      if (header !== null) return header;
      context.addIssue({
        code: "custom",
        message:
          "Must be the name of a header that signs in: Authorization, Cookie, or one with key, token, auth, session or jwt in its name.",
      });
      return z.NEVER;
    }),
    value: z
      .string()
      .min(
        CAMPAIGN_ACCOUNT_LIMITS.valueMin,
        `Must have at least ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} characters: a shorter one cannot be kept out of what the target answers.`,
      )
      // A longer one is not read any further: neither the pattern below nor the rules for what is in it.
      .max(CAMPAIGN_ACCOUNT_LIMITS.valueMax, {
        error: `Must have at most ${CAMPAIGN_ACCOUNT_LIMITS.valueMax} characters.`,
        abort: true,
      })
      .regex(VALUE, "Must be one line of plain characters, without a space at the start or the end."),
  })
  .superRefine(({ header, value }, context) => {
    if (value.toLowerCase().startsWith(`${header}:`))
      context.addIssue({ code: "custom", path: ["value"], message: "Give the value only, without the header's name." });
    else if (HEADER_NAME.test(value))
      context.addIssue({
        code: "custom",
        path: ["value"],
        message: "This is the name of a header. Give the name and the value in the other order.",
      });
    else if (header === "cookie" && !COOKIE_PAIR.test(value))
      context.addIssue({ code: "custom", path: ["value"], message: "Give a cookie as name=value." });
    else if (campaignSecrets(header, value).short)
      context.addIssue({
        code: "custom",
        path: ["value"],
        message: `The password, the token or the session in it must have at least ${CAMPAIGN_ACCOUNT_LIMITS.valueMin} characters: a shorter one cannot be kept out of what the target answers.`,
      });
  });
export type CampaignAccount = z.infer<typeof CampaignAccountSchema>;

/** The accounts of one launch: A, and B if there is a second one. */
export const CampaignAccountsSchema = z
  .array(CampaignAccountSchema)
  .min(1, "Give one or two accounts, or leave them out.")
  .max(CAMPAIGN_ACCOUNT_NAMES.length, "Give one or two accounts.")
  .refine(([a, b]) => a?.value !== b?.value, "Give two different accounts: these are the same.");

/** What is kept and shown of an account. */
export const CampaignAccountShownSchema = z.object({
  name: z.enum(CAMPAIGN_ACCOUNT_NAMES),
  header: z.string().max(CAMPAIGN_ACCOUNT_LIMITS.headerMax),
});
export type CampaignAccountShown = z.infer<typeof CampaignAccountShownSchema>;

export function campaignAccountsShown(accounts: readonly Pick<CampaignAccount, "header">[]): CampaignAccountShown[] {
  return CAMPAIGN_ACCOUNT_NAMES.flatMap((name, index) => {
    const given = accounts[index];
    return given === undefined ? [] : [{ name, header: given.header.toLowerCase() }];
  });
}
