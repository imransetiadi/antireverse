import { createHash, timingSafeEqual } from "node:crypto";
import { readWith, VITALS_LIMITS, VitalsReportSchema, vitalsGood } from "@antireverse/protocol";
import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import type { AppEnv } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import { problem } from "../problem.ts";
import type { SloSink } from "../slo/recorder.ts";
import { doesNotFit } from "../validate.ts";

// Slice 28e (D-266): `POST /v1/ops/vitals` takes what the Console saw of one real page load (SLO-08, PB-19): up to
// three numbers, no page, no person, no tenant. It has a token of its own, `AR_VITALS_TOKEN`, held by the Console's
// server and by nobody's browser, so that the Console never needs the operator token. Without the token configured the
// route answers 404. A report is at most 256 bytes; at most 1,200 a minute are taken in all (a flood cannot write more
// samples than that), the rest get 429. A stranger can still reach the Console's collector, which has its own cap:
// that limit is stated, not closed.

export const VITALS_PER_MINUTE = 1_200;
const BEARER = /^Bearer (\S+)$/i;
const digest = (text: string): Buffer => createHash("sha256").update(text, "utf8").digest();

export function vitalsRoutes(deps: {
  token: string | undefined;
  sink: SloSink | undefined;
  now?: (() => Date) | undefined;
}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const { token, sink } = deps;
  const expected = token === undefined ? undefined : digest(token);
  const now = deps.now ?? (() => new Date());
  let minute = -1;
  let taken = 0;

  const guard = createMiddleware<AppEnv>(async (c, next) => {
    if (expected === undefined || sink === undefined) return problem(c, "not-found");
    const presented = BEARER.exec(c.req.header("authorization") ?? "")?.[1];
    if (presented === undefined || !timingSafeEqual(digest(presented), expected)) return problem(c, "unauthorized");
    return next();
  });

  // Slice 28g: the body is read by the common reader, which stops at the bound; it is read only behind the token.
  routes.post("/v1/ops/vitals", guard, limitBody(VITALS_LIMITS.bodyMaxBytes), async (c) => {
    const text = await c.req.text();
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return problem(c, "validation", [{ path: "", message: "The body must be JSON." }]);
    }
    const parsed = readWith(VitalsReportSchema, body);
    if (!parsed.success) return doesNotFit(c, parsed.error);
    const current = Math.floor(now().getTime() / 60_000);
    if (current !== minute) {
      minute = current;
      taken = 0;
    }
    if (taken >= VITALS_PER_MINUTE) return problem(c, "too-many-vitals");
    taken++;
    sink?.record("SLO-08", vitalsGood(parsed.data), parsed.data.lcp_ms ?? 0);
    return c.body(null, 204);
  });
  return routes;
}
