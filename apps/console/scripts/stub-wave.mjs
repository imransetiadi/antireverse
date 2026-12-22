// The stand-in API's "Distributed credential stuffing" Incident (slice 33b), apart from stub-api.mjs so that a test can
// check its shape against the protocol. Pure: the caller passes the id generators and the times.

const RULE = { key: "distributed-stuffing", title: "Distributed credential stuffing", severity: "high" };
const NETWORKS = 104;
const WINDOW_MS = 200_000;

/**
 * An Incident of the sign-in `route` ("METHOD /route"): `bursts` Detections, `gapMs` apart, the last ending at `endMs`.
 * Its evidence is 20 refused sign-ins, each from a network of its own; it has no network.
 */
export function makeWaveIncident(organizationId, app, { route, status, bursts, endMs, gapMs, newId, uuid }) {
  const iso = (ms) => new Date(ms).toISOString();
  const detections = Array.from({ length: bursts }, (_, index) => {
    const end = endMs - (bursts - 1 - index) * gapMs;
    return {
      id: newId("dtc"),
      rule: RULE.key,
      app_id: app.id,
      environment: app.environment,
      ip_prefix: null,
      count: NETWORKS + 28 * index,
      window_start: iso(end - WINDOW_MS),
      window_end: iso(end),
      detected_at: iso(end + 1_000),
      canary_id: null,
      origin: null,
      route,
      networks: NETWORKS + index,
    };
  });
  const first = detections[0];
  const last = detections.at(-1);
  const [method, path] = route.split(" ");
  const evidence = Array.from({ length: 20 }, (_, index) => {
    const at = endMs - index * 2_000;
    return {
      event_id: uuid(at),
      ts: iso(at),
      type: "request.decision",
      surface: "api",
      request: { method, route: path, status: 401, latency_ms: 41.2 },
      decision: { action: "allow", mode: "enforce", rule_id: null, policy_version: 2 },
      actor: { ip_prefix: `10.7.${index}.0/24`, ip_hash: null },
      signals: [],
      attestation: { status: "missing", verdict: null, risk: null },
      signature: { status: "missing", body: null },
      organization_id: organizationId,
      app_id: app.id,
      environment: app.environment,
      received_at: iso(at + 150),
    };
  });
  const incident = {
    id: newId("inc"),
    app_id: app.id,
    environment: app.environment,
    rule: RULE.key,
    severity: RULE.severity,
    title: RULE.title,
    status,
    ip_prefix: null,
    first_seen: first.window_start,
    last_seen: last.window_end,
    detection_count: detections.length,
    created_at: first.detected_at,
    updated_at: last.detected_at,
    canary_id: null,
    build_id: null,
    origin: null,
    advisory_id: null,
    route,
  };
  return { incident, detections, evidence, actors: [] };
}
