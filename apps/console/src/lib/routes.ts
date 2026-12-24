import type { Environment, IncidentStatus } from "@antireverse/protocol";
import type { ConfirmOutcome } from "@/features/alerts/confirm-result.ts";
import type { AuditQuery } from "@/features/audit/query.ts";
import type { BlockRequest } from "@/features/containment/query.ts";
import type { FindingQuery } from "@/features/findings/query.ts";

/**
 * The confirmation step of the Policy screen: the Rule to promote or the version to roll back to — one
 * at a time, or none.
 */
export type PolicyConfirmation =
  | { promote?: never; rollback?: never }
  | { promote: string; rollback?: never }
  | { promote?: never; rollback: number };

function policy(appId: string, environment?: Environment, confirmation: PolicyConfirmation = {}): string {
  const query = new URLSearchParams();
  if (environment !== undefined) query.set("environment", environment);
  if (confirmation.promote !== undefined) query.set("promote", confirmation.promote);
  if (confirmation.rollback !== undefined) query.set("rollback", String(confirmation.rollback));
  const search = query.toString();
  return `/apps/${appId}/policy${search ? `?${search}` : ""}`;
}

/** The Incident list, optionally filtered by status. */
function incidents(status?: IncidentStatus): string {
  return status === undefined ? "/incidents" : `/incidents?status=${status}`;
}

/**
 * One Incident. Each option opens one confirmation step: `confirm: "resolve"` before resolving, `block` before
 * blocking an Actor or the network (the same address the containment bar's form sends), `lift` before lifting
 * that block.
 */
function incident(
  incidentId: string,
  options: { confirm?: "resolve"; block?: BlockRequest; lift?: string } = {},
): string {
  const query = new URLSearchParams();
  if (options.confirm === "resolve") query.set("confirm", "resolve");
  if (options.block !== undefined) {
    query.set("contain", options.block.kind);
    if (options.block.kind === "actor") query.set("actor", options.block.ipHash);
    query.set("ttl", String(options.block.ttl));
  }
  if (options.lift !== undefined) query.set("lift", options.lift);
  const search = query.toString();
  return `/incidents/${incidentId}${search ? `?${search}` : ""}`;
}

/** The active blocks of an App. With `lift` it opens the step that asks before that block is lifted. */
function containment(appId: string, options: { lift?: string } = {}): string {
  return `/apps/${appId}/containment${options.lift === undefined ? "" : `?lift=${options.lift}`}`;
}

/** The never block list. With `remove` it opens the step that asks before that range is removed. */
function allowlist(options: { remove?: string } = {}): string {
  return options.remove === undefined ? "/settings/allowlist" : `/settings/allowlist?remove=${options.remove}`;
}

/** The alert-channel settings. With `remove` it opens the step that asks before that channel is removed. */
function alerts(options: { remove?: string } = {}): string {
  return options.remove === undefined ? "/settings/alerts" : `/settings/alerts?remove=${options.remove}`;
}

/** The audit log (slice 18a), optionally filtered: `?action=&app=&from=&to=`, in a fixed order. */
function audit(query: AuditQuery = {}): string {
  const search = new URLSearchParams();
  if (query.action !== undefined) search.set("action", query.action);
  if (query.app !== undefined) search.set("app", query.app);
  if (query.from !== undefined) search.set("from", query.from);
  if (query.to !== undefined) search.set("to", query.to);
  const text = search.toString();
  return `/settings/audit${text ? `?${text}` : ""}`;
}

/** The confirmation step Data controls opens through its address (slice 18b): delete, or cancel the deletion. */
export type DataStep = "delete" | "cancel";

/** What Data controls says after a deletion was requested or cancelled. */
export type DataDone = "requested" | "cancelled";

/**
 * Settings → Data controls (slice 18b): `?step=&done=&blocked=1`, in a fixed order. `blocked` says another page was
 * refused for a pending deletion. Never an actor hash: an end user's request stays in the page's forms.
 */
function dataControls(options: { step?: DataStep; done?: DataDone; blocked?: boolean } = {}): string {
  const search = new URLSearchParams();
  if (options.step !== undefined) search.set("step", options.step);
  if (options.done !== undefined) search.set("done", options.done);
  if (options.blocked === true) search.set("blocked", "1");
  const text = search.toString();
  return `/settings/data${text ? `?${text}` : ""}`;
}

/** The filters of a Finding list as a query string, in a fixed order; empty without filters. */
function findingSearch(query: FindingQuery): string {
  const search = new URLSearchParams();
  if (query.severity !== undefined) search.set("severity", query.severity);
  if (query.status !== undefined) search.set("status", query.status);
  if (query.source !== undefined) search.set("source", query.source);
  if (query.advisory !== undefined) search.set("advisory", query.advisory);
  if (query.build !== undefined) search.set("build", query.build);
  const text = search.toString();
  return text ? `?${text}` : "";
}

/** The Organization's Findings, optionally filtered. */
function findings(query: FindingQuery = {}): string {
  return `/findings${findingSearch(query)}`;
}

/** The Findings of one App, optionally filtered. */
function appFindings(appId: string, query: FindingQuery = {}): string {
  return `/apps/${appId}/findings${findingSearch(query)}`;
}

/**
 * One Finding. With `confirm: "ignore"` it opens the step that asks for a reason and a date before ignoring; with
 * `confirm: "enforce"` the step that asks for the typed patch id before enforcing its virtual patch.
 */
function finding(findingId: string, options: { confirm?: "ignore" | "enforce" } = {}): string {
  return `/findings/${findingId}${options.confirm === undefined ? "" : `?confirm=${options.confirm}`}`;
}

/** One Verified Target. With `confirm: "remove"` it opens the step that asks before the target is removed. */
function target(targetId: string, options: { confirm?: "remove" } = {}): string {
  return `/prove/targets/${targetId}${options.confirm === "remove" ? "?confirm=remove" : ""}`;
}

/** What a Campaign's page says once, after a change: it had already ended, or its report could not be made. */
export type CampaignNotice = "ended" | "report-failed";

/**
 * One Campaign (slice 15a). With `confirm: "stop"` it opens the step that asks for a reason before the Campaign is
 * stopped; with `notice` the page says what happened to the last request.
 */
function campaign(campaignId: string, options: { confirm?: "stop"; notice?: CampaignNotice } = {}): string {
  const query = new URLSearchParams();
  if (options.confirm === "stop") query.set("confirm", "stop");
  if (options.notice !== undefined) query.set("notice", options.notice);
  const search = query.toString();
  return `/prove/campaigns/${campaignId}${search ? `?${search}` : ""}`;
}

/** The operator's change of the Campaign switches that was just made. */
export type OpsProveDone = "kill" | "enable" | "suspend" | "resume" | "model-disable" | "model-enable";

/** An operator change of the kill switches on `/ops` (slice 18i, step F). */
export type OpsSwitchDone = "safe-mode-enable" | "safe-mode-disable" | "guard";

/** `/ops` after an operator change of the kill switches: which one. */
function opsSwitch(done: OpsSwitchDone): string {
  return `/ops?switch=${done}`;
}

/** `/ops` after an operator change of the Campaign switches: which one, and how many Campaigns it ended. */
function opsProve(options: { done: OpsProveDone; stopped?: number }): string {
  const query = new URLSearchParams({ prove: options.done });
  if (options.stopped !== undefined) query.set("stopped", String(options.stopped));
  return `/ops?${query.toString()}`;
}

/** The section of the Set up page that lists the Shield versions an App reports. */
export const SHIELD_VERSIONS_ID = "shield-versions";

// The Console's addresses. None of them ever carries a key, a signing secret or a channel URL.
export const ROUTES = {
  /** Slice 24a: the Organizations of the signed-in person — open one, create one or claim one. */
  home: "/",
  /** `/` even when an Organization is open: to switch to another. */
  chooseOrganization: "/?switch=1",
  /** The same, saying that the Organization the person had open is closed while its deletion is pending. */
  organizationClosed: "/?switch=1&closed=deletion",
  signIn: "/sign-in",
  /** Sign-in after the API stopped accepting the session. */
  signInExpired: "/sign-in?reason=expired",
  /** Settings → Members (slice 24a, SCR-13 in part): who belongs to the Organization. */
  members: "/settings/members",
  /** Settings → API keys (slice 24c2): the Organization's keys; an Owner makes and revokes admin keys. */
  keys: "/settings/keys",
  /** Settings → Security (slice 24b): the member's passkeys. */
  security: "/settings/security",
  /** Confirms it is the person (a passkey or an email code), then goes back to `next`, a path of this Console. */
  stepUp: (next: string) => `/step-up?next=${encodeURIComponent(next)}`,
  apps: "/apps",
  newApp: "/apps/new",
  live: (appId: string): string => `/apps/${appId}/live`,
  /** The Set up page of an App (slice 16, SCR-01). Without an Environment it shows the App's own. */
  setup: (appId: string, environment?: Environment): string =>
    `/apps/${appId}/setup${environment === undefined ? "" : `?environment=${environment}`}`,
  /** The Shield versions that an App reports, on its Set up page (slice 56). */
  shieldVersions: (appId: string): string => `/apps/${appId}/setup#${SHIELD_VERSIONS_ID}`,
  /** The Builds of an App, newest first. */
  builds: (appId: string): string => `/apps/${appId}/builds`,
  /** One Build of an App. */
  build: (appId: string, buildId: string): string => `/apps/${appId}/builds/${buildId}`,
  /**
   * The Policy of an App. Without an Environment the screen shows development. With a confirmation it
   * opens the step that asks before a Rule is promoted or a version is rolled back.
   */
  policy,
  incidents,
  incident,
  containment,
  alerts,
  allowlist,
  audit,
  /** The NDJSON export of the audit log, through the Console's route handler that checks the session. */
  auditExport: "/api/audit/export",
  dataControls,
  /** Settings → Usage (slice 17a): the current UTC month, or `month` (`YYYY-MM`). */
  usage: (month?: string): string =>
    month === undefined ? "/settings/usage" : `/settings/usage?month=${encodeURIComponent(month)}`,
  /** Settings → Billing (slice 29a): the plan and this month's usage against it. */
  billing: "/settings/billing",
  /** The NDJSON export of the whole Organization (slice 18b), through a route handler that checks the session. */
  dataExport: "/api/data/export",
  /** The NDJSON export of one actor hash (slice 18b): a form POST to a route handler that checks the session. */
  subjectExport: "/api/data/subject-export",
  /**
   * Where a confirmation link ends up after "Confirm email" (slice 06b): the outcome only, never the token. Public.
   */
  alertConfirmDone: (result: ConfirmOutcome): string => `/alerts/confirm/done?result=${result}`,
  findings,
  appFindings,
  finding,
  /** The Organization's Verified Targets (slice 14). */
  targets: "/prove/targets",
  target,
  /** The current Rules of Engagement, their history and the dry "Check a test" form. */
  rulesOfEngagement: "/prove/rules-of-engagement",
  /** The form that writes and signs a new Rules of Engagement version. */
  newRulesOfEngagement: "/prove/rules-of-engagement/new",
  /** The Organization's Pentest Campaigns (slice 15a). */
  campaigns: "/prove/campaigns",
  /** The form that launches a Campaign. */
  newCampaign: "/prove/campaigns/new",
  campaign,
  /** The JSON report of one Campaign, through the Console's route handler that checks the session. */
  campaignReport: (campaignId: string): string => `/api/campaigns/${campaignId}/report`,
  /** The list proxy the live feed reads whenever its stream opens. */
  events: (appId: string): string => `/api/apps/${appId}/events`,
  /** The set-up proxy the Set up page polls every 5 s. */
  setupApi: (appId: string, environment: Environment): string => `/api/apps/${appId}/setup?environment=${environment}`,
  /** The operator SLO dashboard (slice 18d). Not linked from the tenant navigation. */
  ops: "/ops",
  opsProve,
  opsSwitch,
  /** Operator sign-in with the operator token (slice 18d). */
  opsSignIn: "/ops/sign-in",
  /** Operator sign-in after the API stopped accepting the saved token. */
  opsSignInExpired: "/ops/sign-in?reason=expired",
  /** The route handler that clears a token the API no longer accepts, then opens operator sign-in. */
  opsExpired: "/ops/expired",
  /** The stream proxy the browser's EventSource connects to. */
  stream: (appId: string): string => `/api/apps/${appId}/events/stream`,
} as const;
