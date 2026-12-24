import {
  CAMPAIGN_ENDPOINTS_MAX,
  CAMPAIGN_INTENSITIES,
  CAMPAIGN_LIMITS,
  CAMPAIGN_MODEL_LIMITS,
  CAMPAIGN_SCAN_ACCOUNT_LIMITS,
  CAMPAIGN_SCAN_LIMITS,
  type CampaignAccountUse,
  type CampaignChecks,
  type CampaignEndReason,
  type CampaignEngine,
  type CampaignFindingState,
  type CampaignIntensity,
  type CampaignLocation,
  type CampaignRefusalReason,
  type CampaignRequest,
  type CampaignSendFailure,
  type CampaignStatus,
  campaignChecksSentence,
  campaignEngineKind,
  type Intensity,
  intensityRank,
  isPathExcluded,
  MADE_TOKEN_USES,
  type RulesOfEngagementVersion,
  readEndpointList,
  scanChecksSentence,
  type Target,
  VERIFICATION_FILE_PATH,
} from "@antireverse/protocol";
import { type MessageKey, t } from "@/lib/t.ts";

// The words of Pentest Campaigns (slice 15a). Pure: the same on the server and in the browser. Each record is over a
// closed list of the protocol, so a new status or reason fails to compile until it has words.

export const STATUS_LABEL: Readonly<Record<CampaignStatus, MessageKey>> = {
  queued: "campaign.status.queued",
  running: "campaign.status.running",
  completed: "campaign.status.completed",
  stopped: "campaign.status.stopped",
  refused: "campaign.status.refused",
  failed: "campaign.status.failed",
  interrupted: "campaign.status.interrupted",
};

export const STATUS_HELP: Readonly<Record<CampaignStatus, MessageKey>> = {
  queued: "campaign.status.help.queued",
  running: "campaign.status.help.running",
  completed: "campaign.status.help.completed",
  stopped: "campaign.status.help.stopped",
  refused: "campaign.status.help.refused",
  failed: "campaign.status.help.failed",
  interrupted: "campaign.status.help.interrupted",
};

/** True while a Campaign can still send: the Stop button shows and the page refreshes. */
export const isActive = (status: CampaignStatus): boolean => status === "queued" || status === "running";

export const END_REASON_LABEL: Readonly<Record<CampaignEndReason, MessageKey>> = {
  checks_complete: "campaign.end.checks_complete",
  operator_kill: "campaign.end.operator_kill",
  organization_suspended: "campaign.end.organization_suspended",
  owner_stop: "campaign.end.owner_stop",
  deletion_pending: "campaign.end.deletion_pending",
  malformed_probe: "campaign.end.malformed_probe",
  method_not_allowed: "campaign.end.method_not_allowed",
  path_not_canonical: "campaign.end.path_not_canonical",
  query_not_canonical: "campaign.end.query_not_canonical",
  not_in_catalog: "campaign.end.not_in_catalog",
  target_unknown: "campaign.end.target_unknown",
  target_not_verified: "campaign.end.target_not_verified",
  no_rules_of_engagement: "campaign.end.no_rules_of_engagement",
  out_of_scope: "campaign.end.out_of_scope",
  intensity_exceeds: "campaign.end.intensity_exceeds",
  outside_window: "campaign.end.outside_window",
  rules_replaced: "campaign.end.rules_replaced",
  request_budget: "campaign.end.request_budget",
  time_budget: "campaign.end.time_budget",
  byte_budget: "campaign.end.byte_budget",
  verification_path_excluded: "campaign.end.verification_path_excluded",
  nothing_sent: "campaign.end.nothing_sent",
  nothing_answered: "campaign.end.nothing_answered",
  rules_too_old: "campaign.end.rules_too_old",
  campaigns_disabled: "campaign.end.campaigns_disabled",
  credentials_lost: "campaign.end.credentials_lost",
  target_not_reachable: "campaign.end.target_not_reachable",
  refusal_limit: "campaign.end.refusal_limit",
  target_unhealthy: "campaign.end.target_unhealthy",
  target_rate_limited: "campaign.end.target_rate_limited",
  target_unavailable: "campaign.end.target_unavailable",
  engine_error: "campaign.end.engine_error",
  engine_memory: "campaign.end.engine_memory",
  engine_unmonitored: "campaign.end.engine_unmonitored",
  agent_done: "campaign.end.agent_done",
  turn_budget: "campaign.end.turn_budget",
  tool_misuse: "campaign.end.tool_misuse",
  model_refusal: "campaign.end.model_refusal",
  model_error: "campaign.end.model_error",
  model_unavailable: "campaign.end.model_unavailable",
  spend_cap_campaign: "campaign.end.spend_cap_campaign",
  spend_cap_month: "campaign.end.spend_cap_month",
  spend_cap_lifetime: "campaign.end.spend_cap_lifetime",
  broker_ceiling: "campaign.end.broker_ceiling",
  spend_anomaly: "campaign.end.spend_anomaly",
  api_restart: "campaign.end.api_restart",
  api_shutdown: "campaign.end.api_shutdown",
};

/** The fixed budgets of each engine, from the protocol. */
const ENGINE_LIMITS = {
  "stand-in": CAMPAIGN_LIMITS,
  model: CAMPAIGN_MODEL_LIMITS,
  scanner: CAMPAIGN_SCAN_LIMITS,
} as const;

/**
 * Why a Campaign ended, in a plain sentence. The numbers in it are those of the engine that ran it. The scanner's
 * budgets have changed, and a Campaign does not say which it had: its sentence names none (D-456). It stops by itself before its limits, so its end says no more
 * than that (D-459).
 */
export function endReasonText(reason: CampaignEndReason, engine: Pick<CampaignEngine, "name">): string {
  const kind = campaignEngineKind(engine);
  if (kind === "scanner" && (reason === "request_budget" || reason === "time_budget" || reason === "checks_complete"))
    return t(`campaign.end.${reason}.scanner`);
  const limits = ENGINE_LIMITS[kind];
  return t(END_REASON_LABEL[reason], {
    requests: limits.requestsMax,
    minutes: limits.wallTimeS / 60,
    days: CAMPAIGN_LIMITS.roeMaxAgeDays,
    refusals: limits.refusalsMax,
    failures: CAMPAIGN_LIMITS.consecutiveFailuresMax,
  });
}

/** Why the gate refused a probe, in a few words. */
export const REFUSAL_LABEL: Readonly<Record<CampaignRefusalReason, MessageKey>> = {
  operator_kill: "campaign.refusal.operator_kill",
  organization_suspended: "campaign.refusal.organization_suspended",
  owner_stop: "campaign.refusal.owner_stop",
  deletion_pending: "campaign.refusal.deletion_pending",
  malformed_probe: "campaign.refusal.malformed_probe",
  method_not_allowed: "campaign.refusal.method_not_allowed",
  path_not_canonical: "campaign.refusal.path_not_canonical",
  query_not_canonical: "campaign.refusal.query_not_canonical",
  not_in_catalog: "campaign.refusal.not_in_catalog",
  not_a_link: "campaign.refusal.not_a_link",
  literal_too_long: "campaign.refusal.literal_too_long",
  query_not_allowed: "campaign.refusal.query_not_allowed",
  payload_unknown: "campaign.refusal.payload_unknown",
  repeat_limit: "campaign.refusal.repeat_limit",
  state_change_guard: "campaign.refusal.state_change_guard",
  no_tool_call: "campaign.refusal.no_tool_call",
  target_unknown: "campaign.refusal.target_unknown",
  target_not_verified: "campaign.refusal.target_not_verified",
  no_rules_of_engagement: "campaign.refusal.no_rules_of_engagement",
  out_of_scope: "campaign.refusal.out_of_scope",
  path_excluded: "campaign.refusal.path_excluded",
  intensity_exceeds: "campaign.refusal.intensity_exceeds",
  outside_window: "campaign.refusal.outside_window",
  rules_replaced: "campaign.refusal.rules_replaced",
  request_budget: "campaign.refusal.request_budget",
  time_budget: "campaign.refusal.time_budget",
  byte_budget: "campaign.refusal.byte_budget",
  concurrent_request: "campaign.refusal.concurrent_request",
  campaign_ended: "campaign.refusal.campaign_ended",
};

/** Why a sent request has no response. */
export const SEND_FAILURE_LABEL: Readonly<Record<CampaignSendFailure, MessageKey>> = {
  timeout: "campaign.failure.timeout",
  connect_failed: "campaign.failure.connect_failed",
  tls_failed: "campaign.failure.tls_failed",
  aborted: "campaign.failure.aborted",
  invalid_response: "campaign.failure.invalid_response",
  read_limit: "campaign.failure.read_limit",
};

export const FINDING_STATE_LABEL: Readonly<Record<CampaignFindingState, MessageKey>> = {
  unverified: "campaign.finding.state.unverified",
  confirmed: "campaign.finding.state.confirmed",
  repeated: "campaign.finding.state.repeated",
};

export const FINDING_STATE_HELP: Readonly<Record<CampaignFindingState, MessageKey>> = {
  unverified: "campaign.finding.state.help.unverified",
  confirmed: "campaign.finding.state.help.confirmed",
  repeated: "campaign.finding.state.help.repeated",
};

/** Who had a request sent, and how its path came to be (slice 15b; of the scanner, slice 52). */
export const REQUEST_SOURCE_LABEL: Readonly<Record<NonNullable<CampaignRequest["source"]>, MessageKey>> = {
  ownership: "campaign.requests.source.ownership",
  link: "campaign.requests.source.link",
  seed: "campaign.requests.source.seed",
  literal: "campaign.requests.source.literal",
  repeat: "campaign.requests.source.repeat",
  control: "campaign.requests.source.control",
  description: "campaign.requests.source.description",
  script: "campaign.requests.source.script",
  listed: "campaign.requests.source.listed",
};

/** As whom a request went out (slice 55). */
export const REQUEST_ACCOUNT_LABEL: Readonly<Record<CampaignAccountUse, MessageKey>> = {
  A: "campaign.requests.account.A",
  B: "campaign.requests.account.B",
  changed: "campaign.requests.account.changed",
  unsigned: "campaign.requests.account.unsigned",
  unsigned_mixed: "campaign.requests.account.unsigned_mixed",
  signature_removed: "campaign.requests.account.signature_removed",
  known_secret: "campaign.requests.account.known_secret",
};

/** Characters shown of a path the AI model wrote (D-177). */
export const LITERAL_PATH_SHOWN = 80;
/** Text the AI model wrote, as it is shown: cut, never a link. */
export const cutLiteral = (text: string): string =>
  text.length > LITERAL_PATH_SHOWN ? `${text.slice(0, LITERAL_PATH_SHOWN)}…` : text;

/** Where a redirect pointed; it was never followed. */
export const LOCATION_LABEL: Readonly<Record<CampaignLocation, MessageKey>> = {
  "same-host": "campaign.evidence.location.same-host",
  "other-host": "campaign.evidence.location.other-host",
};

/** What a Campaign does, in the numbers of the protocol's fixed limits. Each engine has its own budgets. */
export function campaignEffect(engine: Pick<CampaignEngine, "name">): string {
  const kind = campaignEngineKind(engine);
  const values = {
    requests: ENGINE_LIMITS[kind].requestsMax,
    rate: Math.round(1000 / CAMPAIGN_LIMITS.minSpacingMs),
    minutes: ENGINE_LIMITS[kind].wallTimeS / 60,
  };
  if (kind === "model") return t("campaign.effect.model", { ...values, turns: CAMPAIGN_MODEL_LIMITS.turnsMax });
  return t(kind === "scanner" ? "campaign.effect.scanner" : "campaign.effect", values);
}

/** What a scanner Campaign with a test account does more (slice 55). */
export function accountsEffect(): string {
  const { wallTimeS, changedMax } = CAMPAIGN_SCAN_ACCOUNT_LIMITS;
  return t("campaign.effect.scanner.accounts", {
    minutes: wallTimeS / 60,
    changed: changedMax,
    tokens: MADE_TOKEN_USES.length,
  });
}

/** True for the one header in which most targets expect a scheme (`Bearer`) before the token (slice 55). */
export const isAuthorization = (header: string): boolean => header.trim().toLowerCase() === "authorization";

/** What the form remembers of a credential as it is typed: whether it is a single word, never the text. */
export function schemeOf(value: string): "" | "bare" | "whole" {
  const typed = value.trim();
  if (typed === "") return "";
  return /\s/.test(typed) ? "whole" : "bare";
}

/** Characters of the list of endpoints in the form: well inside the megabyte that one form may send. */
export const ENDPOINTS_TEXT_MAX = 400_000;

/**
 * What was read from a typed list or a pasted API description, before it is sent: how many endpoints, and what is
 * left out. Null for an empty text.
 */
export function endpointsReadText(typed: string, host: string): string | null {
  if (typed.trim() === "") return null;
  const { endpoints, more, writes, unusable } = readEndpointList(typed, host);
  const left = [
    more > 0 ? t("campaign.new.endpoints.left.more", { count: more, max: CAMPAIGN_ENDPOINTS_MAX }) : null,
    writes > 0 ? t("campaign.new.endpoints.left.writes", { count: writes }) : null,
    unusable > 0 ? t("campaign.new.endpoints.left.unusable", { count: unusable, host }) : null,
  ].filter((part) => part !== null);
  const read = t("campaign.new.endpoints.read", { count: endpoints.length });
  return left.length === 0 ? read : `${read} ${t("campaign.new.endpoints.left", { parts: left.join("; ") })}`;
}

/** The checks of a Campaign that ended, in the words of its engine. */
export const endedChecksText = (engine: Pick<CampaignEngine, "name">, checks: CampaignChecks): string =>
  campaignEngineKind(engine) === "scanner" ? scanChecksSentence(checks) : campaignChecksSentence(checks);

const DAY_MS = 86_400_000;

/** Why the form has nothing to offer. */
export type NotEligible =
  | "no-targets"
  | "no-verified"
  | "no-rules"
  | "rules-too-old"
  | "none-in-scope"
  | "verification-path-excluded";

export type Eligibility = { kind: "ok"; targets: Target[] } | { kind: "none"; why: NotEligible };

/**
 * The targets a Campaign can be launched against now: verified, and in the scope of the current Rules of Engagement,
 * which were signed at most 90 days ago. A target verified through the file starts its Campaign by reading that file,
 * so Rules that exclude the file's path leave it out; a target its DNS record proves needs no file (slice 50, D-372).
 * Otherwise the first reason nothing qualifies. The API checks all of it again (and that the last ownership check is
 * recent) and alone decides.
 */
export function eligibility(
  targets: readonly Target[],
  current: Pick<RulesOfEngagementVersion, "scope" | "signed_at" | "exclusions"> | null,
  nowMs: number,
): Eligibility {
  if (targets.length === 0) return { kind: "none", why: "no-targets" };
  const verified = targets.filter((target) => target.status === "verified");
  if (verified.length === 0) return { kind: "none", why: "no-verified" };
  if (current === null) return { kind: "none", why: "no-rules" };
  if (!(nowMs - Date.parse(current.signed_at) <= CAMPAIGN_LIMITS.roeMaxAgeDays * DAY_MS)) {
    return { kind: "none", why: "rules-too-old" };
  }
  const inScope = verified.filter((target) => current.scope.includes(target.id));
  if (inScope.length === 0) return { kind: "none", why: "none-in-scope" };
  const startable = isPathExcluded(VERIFICATION_FILE_PATH, current.exclusions)
    ? inScope.filter((target) => target.method !== "file")
    : inScope;
  if (startable.length === 0) return { kind: "none", why: "verification-path-excluded" };
  return { kind: "ok", targets: startable };
}

/** The intensities the form offers: passive and safe-active, never full, and never more than was signed. */
export function offeredIntensities(signed: Intensity): CampaignIntensity[] {
  return CAMPAIGN_INTENSITIES.filter((intensity) => intensityRank(intensity) <= intensityRank(signed));
}
