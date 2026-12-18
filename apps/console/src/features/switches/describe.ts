import type {
  AppGuardSwitch,
  AppSafeMode,
  Environment,
  GlobalGuardSwitch,
  GlobalSafeMode,
  GuardLevel,
  SafeModeScope,
  SwitchActor,
  SwitchesResponse,
} from "@antireverse/protocol";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

/** What the operator types to confirm a change of every App (ticket 18i §2.5). */
export const ALL_APPS = "all Apps";

// Slice 18i, step F: what the switches in force (`GET /v1/switches`) mean for one App or App Environment, in words.

/** Whether an App Environment is in safe mode, through which switch, and the switches themselves. */
export interface AppEnvironmentSafeMode {
  scope: SafeModeScope | null;
  own: AppSafeMode | null;
  global: GlobalSafeMode | null;
}

export function appSafeMode(
  switches: SwitchesResponse,
  appId: string,
  environment: Environment,
): AppEnvironmentSafeMode {
  const own =
    switches.safe_mode.app_environments.find((entry) => entry.app_id === appId && entry.environment === environment) ??
    null;
  const global = switches.safe_mode.global;
  const scope: SafeModeScope | null = own && global ? "both" : own ? "app" : global ? "global" : null;
  return { scope, own, global };
}

const STRICTNESS: Readonly<Record<GuardLevel, number>> = { on: 0, integrity_off: 1, off: 2 };

/** The App's own Guard switch, the global one, and the level that applies: the stricter of the two. */
export interface AppGuard {
  level: GuardLevel;
  own: AppGuardSwitch | null;
  global: GlobalGuardSwitch | null;
}

export function appGuard(switches: SwitchesResponse, appId: string): AppGuard {
  const own = switches.guard.apps.find((entry) => entry.app_id === appId) ?? null;
  const global = switches.guard.global;
  const ownLevel: GuardLevel = own?.level ?? "on";
  const globalLevel: GuardLevel = global?.level ?? "on";
  return { level: STRICTNESS[globalLevel] > STRICTNESS[ownLevel] ? globalLevel : ownLevel, own, global };
}

/** Who threw a switch, in words. Ids are shown as the API gave them. */
export function actorText(actor: SwitchActor): string {
  if (actor.kind === "admin_key") return t("switches.actor.admin_key", { id: actor.key_id });
  if (actor.kind === "user") return t("switches.actor.user", { id: actor.user_id });
  return t("switches.actor.operator");
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** How long a switch has held, in whole days or hours, never rounded up. */
export function ageText(since: string, now: number): string {
  const held = Math.max(0, now - Date.parse(since));
  if (!Number.isFinite(held)) return t("switches.age.recent");
  const days = Math.floor(held / DAY);
  if (days > 1) return t("switches.age.days", { count: days });
  if (days === 1) return t("switches.age.day");
  const hours = Math.floor(held / HOUR);
  if (hours > 1) return t("switches.age.hours", { count: hours });
  if (hours === 1) return t("switches.age.hour");
  return t("switches.age.recent");
}

/** "Thrown by …, in force …. Reason: …" for one switch. */
export function sinceText(entry: { actor: SwitchActor; since: string; reason: string }, now: number): string {
  return t("switches.since", {
    who: actorText(entry.actor),
    time: formatDateTime(entry.since).text,
    age: ageText(entry.since, now),
    reason: entry.reason,
  });
}

/** Whether anything holds for the Organization at all (top bar). */
export function anySafeMode(switches: SwitchesResponse): boolean {
  return switches.safe_mode.global !== null || switches.safe_mode.app_environments.length > 0;
}
