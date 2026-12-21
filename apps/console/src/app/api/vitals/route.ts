import { VITALS_LIMITS, VitalsReportSchema } from "@antireverse/protocol";
import type { NextRequest } from "next/server";
import { apiBaseUrl } from "@/lib/api.ts";
import { crossSiteRefusal } from "@/lib/download-guard.ts";

// Slice 28e (D-266): the collector of the page-load numbers the Console's own script sends (SLO-08). It checks the
// report against the protocol's schema and forwards only its three numbers to the API's `POST /v1/ops/vitals` with
// `AR_VITALS_TOKEN`, which only this server holds. Without the token it does nothing. No cookie, page address or header
// of the visitor is forwarded. A cap of PER_MINUTE a minute keeps a flood from becoming API traffic; past it, reports
// are dropped. A failure here is never shown: the answer is 204 whether or not the report got through.

const PER_MINUTE = 600;
let minute = -1;
let taken = 0;

const json = (status: number): Response => new Response(null, { status, headers: { "cache-control": "no-store" } });

export async function POST(request: NextRequest): Promise<Response> {
  const refused = crossSiteRefusal(request);
  if (refused) return refused;
  const text = await request.text();
  if (Buffer.byteLength(text, "utf8") > VITALS_LIMITS.bodyMaxBytes) return json(413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return json(400);
  }
  const parsed = VitalsReportSchema.safeParse(body);
  if (!parsed.success) return json(400);
  const token = process.env.AR_VITALS_TOKEN?.trim();
  if (!token) return json(204);
  const current = Math.floor(Date.now() / 60_000);
  if (current !== minute) {
    minute = current;
    taken = 0;
  }
  if (taken >= PER_MINUTE) return json(204);
  taken++;
  try {
    await fetch(`${apiBaseUrl()}/v1/ops/vitals`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify(parsed.data),
      signal: AbortSignal.timeout(2_000),
    });
  } catch {
    // Dropped: a report is a sample, not a record.
  }
  return json(204);
}
