// The session cookies that an answer gives without `Secure` or `HttpOnly` (slice 57, D-444): their names and what is
// missing, never a value. Read from the headers, so that a page whose body is not read says it too.
//
// Names and values are the target's: hostile until shown otherwise. Everything here is bounded and nothing throws.

export interface OpenCookie {
  readonly name: string;
  /** `sid without Secure and HttpOnly`. */
  readonly says: string;
}

const COOKIES_MAX = 50;
const OPEN_MAX = 10;
/** A session has a value that nobody guesses: a shorter one says something else (`logged_in=no`, a time). */
const VALUE_MIN = 12;
const COOKIE_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;

/** What makes a cookie's name another one for each site or visitor: it reads like a secret itself. `*` stands for it. */
const RANDOM = [/[0-9a-f]{16,}/gi, /(?=[A-Za-z]{0,64}\d)[A-Za-z0-9]{24,}/g] as const;

/** Words of a name that sign someone in: `next-auth.session-token`, `accessToken`, `PHPSESSID`. */
const SIGNS_IN =
  /^(?:(?:php|j|cf|s|user|app)?sess(?:ion)?(?:id|key|token)?|aspsessionid[a-z]{0,16}|s?sid|(?:access|auth|bearer|cf|id|jwt|login|refresh|user)?token|jwt|auth(?:n|entication)?|remember(?:me)?|identity|loggedin)$/;
const NAMES = /^\.asp(?:xauth|net(?:core)?\.(?:cookies|identity|session|applicationcookie))|logged[._-]?in(?![a-z])/i;
/**
 * …and those that say that it is something about a session (when it ends, which server has it, how it began), is
 * meant for the page's own script, or belongs to a tool that counts visits.
 */
const SAYS_ELSE =
  /^(?:expir\w*|timeout|ttl|time|start|started|last|count|seen|affinity|sticky|method|type|provider|state|nonce|pkce|verifier|callback|url|redirect|return|language|lang|locale|theme|consent|banner|csrf|xsrf|anticsrf|antiforgery|forgery|verification|authenticity|captcha|recaptcha|hj|optimizely|kndctr|adobe|amplitude|amp|mixpanel|intercom|analytics|matomo|piwik|pk|segment|posthog|snowplow|visit|visitor|track|tracker|tracking)$/;
/** Azure's Application Insights. */
const TOOL = /^ai_/;

/** The words of a name: `ASP.NET_SessionId` is asp, net, session, id. */
const wordsOf = (name: string): string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter(Boolean);

function isSession(name: string): boolean {
  const words = wordsOf(name);
  return (
    !TOOL.test(name) &&
    !words.some((word) => SAYS_ELSE.test(word)) &&
    (NAMES.test(name) || words.some((word) => SIGNS_IN.test(word)))
  );
}

/** Taken away, not given: by its attributes as a browser reads them (RFC 6265, 5.2). */
function isRemoval(said: ReadonlyMap<string, string>): boolean {
  const age = said.get("max-age");
  if (age !== undefined && /^-?\d{1,16}$/.test(age)) return Number(age) <= 0;
  const until = (said.get("expires") ?? "").slice(0, 64);
  // Without a time of day it is no date for a browser: `Expires=0`.
  return /\d{1,2}:\d{1,2}:\d{1,2}/.test(until) && Date.parse(until) <= Date.now();
}

export function openCookies(headers: Readonly<Record<string, string | string[] | undefined>>): OpenCookie[] {
  const given = headers["set-cookie"] ?? [];
  const open: OpenCookie[] = [];
  for (const cookie of (Array.isArray(given) ? given : [given]).slice(0, COOKIES_MAX)) {
    const [pair = "", ...attributes] = cookie.split(";").map((part) => part.trim());
    const at = pair.indexOf("=");
    const full = pair.slice(0, Math.max(0, at)).trim();
    const value = pair
      .slice(at + 1)
      .trim()
      .replace(/^"|"$/g, "");
    if (!COOKIE_NAME.test(full) || value.length < VALUE_MIN) continue;
    const name = RANDOM.reduce((left, random) => left.replace(random, "*"), full);
    if (!isSession(name)) continue;
    const said = new Map<string, string>();
    for (const attribute of attributes) {
      const [key = "", ...rest] = attribute.split("=");
      said.set(key.trim().toLowerCase(), rest.join("=").trim());
    }
    const missing = [said.has("secure") ? "" : "Secure", said.has("httponly") ? "" : "HttpOnly"].filter(Boolean);
    if (missing.length === 0 || isRemoval(said) || open.some((other) => other.name === name)) continue;
    open.push({ name, says: `${name} without ${missing.join(" and ")}` });
    if (open.length === OPEN_MAX) break;
  }
  return open;
}
