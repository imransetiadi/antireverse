// The scripted stand-in engine of Pentest Campaigns (slice 15a, D-105), as the host sees it: the engine's module — its
// tag, its checks, its Findings' titles and its probe catalog (D-110). The catalog and the run themselves are in
// stand-in-core.ts, which is what the engine child loads (slice 15b, D-167); everything of it is re-exported here.
import {
  CAMPAIGN_LIMITS,
  type CampaignCatalogProbe,
  type CampaignEngine,
  type CampaignSeverity,
  campaignCatalog,
  INTENSITIES,
  STAND_IN_ENGINE,
} from "@antireverse/protocol";
import {
  type EngineContext,
  EVIDENCE_WINDOW_MAX,
  INTENSITY_ORDER,
  runStandIn,
  STAND_IN_CATALOG,
} from "./stand-in-core.ts";

export {
  type EngineCheck,
  type EngineContext,
  type EngineFinding,
  EVIDENCE_WINDOW_MAX,
  INTENSITY_ORDER,
  runStandIn,
  STAND_IN_CATALOG,
  STAND_IN_MARKER,
  STAND_IN_REDIRECT,
  type StandInCheck,
} from "./stand-in-core.ts";

// The core's two constants are the protocol's: a core that drifted is refused when the host loads it.
if (
  EVIDENCE_WINDOW_MAX !== CAMPAIGN_LIMITS.evidenceWindowMax ||
  INTENSITY_ORDER.length !== INTENSITIES.length ||
  INTENSITY_ORDER.some((name, index) => name !== INTENSITIES[index])
) {
  throw new TypeError("The stand-in's constants differ from the protocol's.");
}

function freeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const member of Object.values(value)) freeze(member);
  }
  return value;
}

/** An engine: its tag and its run. */
export interface CampaignEngineModule {
  readonly tag: CampaignEngine;
  /** The ids of every check it may run, for a report's count of skipped checks. */
  readonly checks: readonly string[];
  /**
   * The title and severity of each check's Finding, by check id: a host stores these, not the words a running engine
   * reports, so that a Finding's title is never text an engine made up from a response.
   */
  readonly findings: Readonly<Record<string, { readonly title: string; readonly severity: CampaignSeverity }>>;
  /**
   * Every probe the engine may send (D-110): exact method and path, and the shape of each query value. The host
   * reads it from here — from the engine's definition, when the module is loaded — and gives it to the request gate,
   * which sends nothing else. An engine that runs cannot add to it: it is not part of anything a worker posts.
   */
  readonly probes: readonly CampaignCatalogProbe[];
  run(context: EngineContext): Promise<void>;
}

/**
 * The probe catalog of the stand-in: the probe of each check, with each query value held to the one text the check
 * sends. Validated when this module is loaded (`campaignCatalog` throws on a path that is not canonical, a value that
 * is too long, a probe twice).
 */
const STAND_IN_PROBES = campaignCatalog(
  STAND_IN_CATALOG.map((check) => ({
    method: check.probe.method,
    path: check.probe.path,
    // The check this probe serves: a Finding of the check rests only on this probe's requests.
    checks: [check.id],
    ...(check.probe.query === undefined
      ? {}
      : { query: Object.fromEntries(Object.entries(check.probe.query).map(([name, exact]) => [name, { exact }])) }),
  })),
);

export const standInEngine: CampaignEngineModule = Object.freeze({
  tag: STAND_IN_ENGINE,
  checks: Object.freeze(STAND_IN_CATALOG.map((check) => check.id)),
  findings: freeze(
    Object.fromEntries(STAND_IN_CATALOG.map((check) => [check.id, { title: check.title, severity: check.severity }])),
  ),
  probes: STAND_IN_PROBES,
  run: runStandIn,
});
