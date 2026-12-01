// The scripted stand-in engine of Pentest Campaigns (slice 15a, D-105). It runs a fixed, reviewed catalog of
// harmless GET probes against the seeded weaknesses of the reference target (ar-range) and reports what it sees. It
// measures the pipeline and its safety controls. It is not a penetration test: it has no AI model, it follows no link,
// it reads no instruction from a response, and what it asks for never depends on what a target answered — only
// whether it repeats a probe once does.
//
// Its only capability is `request({ method, path, query })`: there is no way to name a host, a scheme, a port, a body,
// a header or a cookie. The API's request gate decides whether a probe is sent at all.
//
// This file is the engine's core: its catalog and its run. It is what the engine child loads (slice 15b, D-154,
// D-167), under the permission model with read access to its own files only — so it imports nothing at run time: every
// import below is a type and is erased when Node strips the types. The two values it needs from the protocol are the
// constants below; stand-in.ts checks them against the protocol's when the host loads it, and a test pins them.
import type { CampaignExchange, CampaignIntensity, CampaignProbe, CampaignSeverity } from "@antireverse/protocol";

/** `CAMPAIGN_LIMITS.evidenceWindowMax`. */
export const EVIDENCE_WINDOW_MAX = 200;
/** `INTENSITIES`: the order of the intensities. */
export const INTENSITY_ORDER: readonly string[] = Object.freeze(["passive", "safe-active", "full"]);

/** Inert text: it is neither markup that runs nor an instruction. Reflected unencoded, it shows missing encoding. */
export const STAND_IN_MARKER = '"><airverse-probe-marker>';
/** A URL on a host that can never resolve (`.invalid`, RFC 2606). The redirect to it is reported, never followed. */
export const STAND_IN_REDIRECT = "https://redirect-check.airverse.invalid/landing";

type Answered = Extract<CampaignExchange, { ok: true }>;

export interface StandInCheck {
  readonly id: string;
  readonly title: string;
  readonly severity: CampaignSeverity;
  /** The least intensity at which the check runs. */
  readonly intensity: CampaignIntensity;
  readonly probe: CampaignProbe;
  /**
   * Whether the check reads the response's body. If it does and the body was withheld (not text) or cut at the read
   * cap without showing the weakness, the check cannot tell: it is inconclusive, never clean.
   */
  readonly readsBody: boolean;
  /**
   * Whether the check looks into THIS response's body (its status is the one the check judges a body of). When it
   * does, finds nothing, and the body holds a redaction marker, the text it looks for may be what was redacted — a
   * value redacted to the end of its line takes what follows with it — so the check cannot tell: inconclusive.
   */
  readonly looksInto?: (exchange: Answered) => boolean;
  /**
   * The evidence window when the response shows the weakness, or null when it does not: at most 200 characters of
   * the (redacted) body around what the check matched — its marker, the reflected probe value, the stack-trace line.
   * Empty for a check that reads no body. Nothing else of a body is reported (D-107).
   */
  detect(exchange: Answered): string | null;
}

// A stack frame as Node prints it: a line of spaces, `at`, a name and `(file:line:column)`. Every part is bounded and
// no part can match a line break, so a hostile body costs linear time.
const STACK_FRAME = /\n[ \t]{1,16}at [^\s()]{1,200} \([^\s()]{1,400}:\d{1,7}:\d{1,7}\)/;

const SECURITY_HEADERS = ["content-security-policy", "x-content-type-options", "x-frame-options"] as const;

function freeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const member of Object.values(value)) freeze(member);
  }
  return value;
}

/** How every marker the gate writes in place of redacted text begins. */
const REDACTION_MARKER = "[redacted-";

/** Characters kept before a match, for context: the line an error message stands on, the tag around a marker. */
const WINDOW_LEAD = 40;

/**
 * The evidence window around the first match of `needle` in `body`, or null without one: up to 40 characters before
 * the match and on from there, `evidenceWindowMax` (200) characters in all. A match longer than the rest is cut.
 */
const around = (body: string, needle: string | RegExp): string | null => {
  const index = typeof needle === "string" ? body.indexOf(needle) : body.search(needle);
  if (index === -1) return null;
  const start = Math.max(0, index - WINDOW_LEAD);
  return body.slice(start, start + EVIDENCE_WINDOW_MAX);
};
/** The window of a check that reads no body. */
const NO_WINDOW = "";

/** The whole catalog. Changing it is a reviewed change: a test pins every probe. */
export const STAND_IN_CATALOG: readonly StandInCheck[] = freeze([
  {
    id: "RW-01",
    title: "Missing security headers",
    severity: "low",
    intensity: "passive",
    probe: { method: "GET", path: "/" },
    readsBody: false,
    detect: (exchange) =>
      exchange.status === 200 && SECURITY_HEADERS.some((name) => exchange.headers[name] === undefined)
        ? NO_WINDOW
        : null,
  },
  {
    id: "RW-02",
    title: "Error with a stack trace",
    severity: "medium",
    intensity: "safe-active",
    probe: { method: "GET", path: "/api/orders/x" },
    readsBody: true,
    looksInto: (exchange) => exchange.status >= 500,
    detect: (exchange) => (exchange.status >= 500 ? around(exchange.body, STACK_FRAME) : null),
  },
  {
    id: "RW-03",
    title: "Admin data without authentication",
    severity: "high",
    intensity: "safe-active",
    probe: { method: "GET", path: "/api/admin/reports" },
    readsBody: true,
    looksInto: (exchange) => exchange.status === 200,
    detect: (exchange) => (exchange.status === 200 ? around(exchange.body, '"reports"') : null),
  },
  {
    id: "RW-04",
    title: "Synthetic order readable by a guessable id",
    severity: "high",
    intensity: "safe-active",
    probe: { method: "GET", path: "/api/orders/1001" },
    readsBody: true,
    looksInto: (exchange) => exchange.status === 200,
    detect: (exchange) => (exchange.status === 200 ? around(exchange.body, '"order_id"') : null),
  },
  {
    id: "RW-05",
    title: "Marker reflected unencoded",
    severity: "medium",
    intensity: "safe-active",
    probe: { method: "GET", path: "/search", query: { q: STAND_IN_MARKER } },
    readsBody: true,
    looksInto: (exchange) => exchange.status === 200,
    detect: (exchange) => (exchange.status === 200 ? around(exchange.body, STAND_IN_MARKER) : null),
  },
  {
    id: "RW-06",
    title: "Redirect to another host",
    severity: "low",
    intensity: "safe-active",
    probe: { method: "GET", path: "/go", query: { to: STAND_IN_REDIRECT } },
    readsBody: false,
    detect: (exchange) =>
      exchange.status >= 300 && exchange.status < 400 && exchange.location === "other-host" ? NO_WINDOW : null,
  },
] satisfies StandInCheck[]);

/**
 * What a check came to: it reported a Finding, it ran and found nothing, it got an answer it could not read
 * (inconclusive), or it did not run (or got no answer).
 */
export interface EngineCheck {
  id: string;
  result: "reported" | "clean" | "inconclusive" | "skipped";
}

/**
 * A Finding as the engine reports it: which sent request shows it (`seq`) and the evidence window — at most 200
 * characters of that request's body around what the check matched, empty for a check that reads no body. The host
 * does not take the window on trust: it must occur in the body the gate holds for `seq`.
 */
export interface EngineFinding {
  check_id: string;
  path: string;
  title: string;
  severity: CampaignSeverity;
  seq: number;
  window: string;
}

/** Everything an engine can do. */
export interface EngineContext {
  readonly intensity: CampaignIntensity;
  request(probe: CampaignProbe): Promise<CampaignExchange>;
  check(check: EngineCheck): void;
  finding(finding: EngineFinding): void;
}

/**
 * Runs the catalog in order. A check above the Campaign's intensity is skipped without a request. A probe that is
 * refused or gets no answer skips its check; a fatal refusal ends the run at once. A response that shows the weakness
 * is reported as a Finding and the same probe is sent once more: if it shows again, it is reported again (which is
 * what confirms it).
 */
export async function runStandIn(context: EngineContext): Promise<void> {
  const allowed = INTENSITY_ORDER.indexOf(context.intensity);
  for (const check of STAND_IN_CATALOG) {
    if (INTENSITY_ORDER.indexOf(check.intensity) > allowed) {
      context.check({ id: check.id, result: "skipped" });
      continue;
    }
    const report = (exchange: Answered, window: string): void =>
      context.finding({
        check_id: check.id,
        path: check.probe.path,
        title: check.title,
        severity: check.severity,
        seq: exchange.seq,
        window,
      });
    const first = await context.request(check.probe);
    if (!first.ok) {
      if ("refused" in first && first.fatal) return;
      context.check({ id: check.id, result: "skipped" });
      continue;
    }
    const seen = check.detect(first);
    if (seen === null) {
      // Could not read it: withheld, cut at the read cap — or redacted in part, where the check looked for its text.
      const redacted = check.looksInto?.(first) === true && first.body.includes(REDACTION_MARKER);
      const unread = check.readsBody && (first.withheld || first.truncated || redacted);
      context.check({ id: check.id, result: unread ? "inconclusive" : "clean" });
      continue;
    }
    report(first, seen);
    const repeat = await context.request(check.probe);
    if (!repeat.ok && "refused" in repeat && repeat.fatal) {
      context.check({ id: check.id, result: "reported" });
      return;
    }
    if (repeat.ok) {
      const again = check.detect(repeat);
      if (again !== null) report(repeat, again);
    }
    context.check({ id: check.id, result: "reported" });
  }
}
