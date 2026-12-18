import type { SwitchesResponse } from "@antireverse/protocol";
import Link from "next/link";
import type { ReactNode } from "react";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";
import { anySafeMode, appGuard, sinceText } from "./describe.ts";

interface Item {
  key: string;
  kind: "app-safe-mode" | "global-safe-mode" | "guard";
  level?: string;
  text: string;
  detail?: string | undefined;
  links: ReadonlyArray<{ href: string; label: string }>;
}

const LINK = "body-4 text-fg underline underline-offset-2";

/**
 * The banner of the kill switches (slice 18i, step F): full width above the top bar while a switch holds, in the
 * warning style. On an App's pages: each of its App Environments in safe mode, global safe mode, and its Guard level
 * while not on — each with what is suspended, who threw it, since when, for how long and why, and that Containment
 * blocks still block. Without an App: the Organization summed up. A named region, as the deletion banner.
 */
export function SwitchesBanner({
  switches,
  appId,
  now = Date.now(),
}: {
  switches: SwitchesResponse | null | undefined;
  appId?: string | undefined;
  now?: number | undefined;
}) {
  if (!switches) return null;
  const items: Item[] = [];
  const global = switches.safe_mode.global;

  if (appId === undefined) {
    const count = switches.safe_mode.app_environments.length;
    if (count > 0) {
      items.push({
        key: "summary",
        kind: "app-safe-mode",
        text: count === 1 ? t("switches.banner.summary.one") : t("switches.banner.summary", { count }),
        links: [],
      });
    }
  } else {
    for (const entry of switches.safe_mode.app_environments) {
      if (entry.app_id !== appId) continue;
      items.push({
        key: `app:${entry.environment}`,
        kind: "app-safe-mode",
        text: t("switches.banner.app", { environment: entry.environment }),
        detail: sinceText(entry, now),
        links: [
          { href: ROUTES.policy(appId, entry.environment), label: t("switches.banner.link.policy") },
          { href: ROUTES.containment(appId), label: t("switches.banner.link.containment") },
        ],
      });
    }
  }
  if (global) {
    items.push({
      key: "global",
      kind: "global-safe-mode",
      text: t("switches.banner.global"),
      detail: sinceText(global, now),
      links:
        appId === undefined ? [] : [{ href: ROUTES.containment(appId), label: t("switches.banner.link.containment") }],
    });
  }
  const guard = appId === undefined ? null : appGuard(switches, appId);
  if (guard && guard.level !== "on") {
    // The switch that sets the level shown: the global one when it is the stricter.
    const source = guard.own?.level === guard.level ? guard.own : guard.global;
    items.push({
      key: "guard",
      kind: "guard",
      level: guard.level,
      text: `${t(guard.level === "off" ? "switches.banner.guard.off" : "switches.banner.guard.integrity_off")}${
        source === guard.global ? ` ${t("switches.banner.guard.scope.global")}` : ""
      }`,
      detail: source ? sinceText(source, now) : undefined,
      links:
        appId === undefined ? [] : [{ href: `${ROUTES.setup(appId)}#guard`, label: t("switches.banner.link.guard") }],
    });
  } else if (appId === undefined && switches.guard.global === null && switches.guard.apps.length > 0) {
    // The Organization summed up: its Apps whose own Guard switch is not on.
    const count = switches.guard.apps.length;
    items.push({
      key: "guard",
      kind: "guard",
      text: count === 1 ? t("switches.banner.guard.apps.one") : t("switches.banner.guard.apps", { count }),
      links: [],
    });
  } else if (appId === undefined && switches.guard.global) {
    const level = switches.guard.global.level;
    items.push({
      key: "guard",
      kind: "guard",
      level,
      text: `${t(level === "off" ? "switches.banner.guard.off" : "switches.banner.guard.integrity_off")} ${t("switches.banner.guard.scope.global")}`,
      detail: sinceText(switches.guard.global, now),
      links: [],
    });
  }
  if (items.length === 0) return null;

  return (
    <section
      aria-labelledby="switches-banner-title"
      data-testid="switches-banner"
      className="border-sev-medium border-b-2 bg-surface-raised px-4 py-3"
    >
      <div className="mx-auto flex max-w-6xl flex-col gap-2">
        <p id="switches-banner-title" className="heading-6 text-fg">
          {t("switches.banner.title")}
        </p>
        <ul className="flex list-none flex-col gap-2">
          {items.map((item) => (
            <li
              key={item.key}
              data-testid="switches-banner-item"
              data-kind={item.kind}
              data-level={item.level}
              className="flex flex-col gap-0.5"
            >
              <p className="body-4 text-fg">{item.text}</p>
              {/* The reason is a person's text: shown as text only. */}
              {item.detail ? <p className="break-words body-5 text-fg-muted">{item.detail}</p> : null}
              {item.links.length > 0 ? (
                <p className="flex flex-wrap gap-x-4">
                  {item.links.map(
                    (link): ReactNode => (
                      <Link key={link.href} href={link.href} className={LINK}>
                        {link.label}
                      </Link>
                    ),
                  )}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

/** The top bar's state while safe mode holds anywhere in the Organization, or the App's Guard is not on. */
export function SwitchesState({ switches, appId }: { switches: SwitchesResponse; appId?: string | undefined }) {
  const safe = anySafeMode(switches);
  const guard = appId === undefined ? null : appGuard(switches, appId);
  const guardLevel = guard && guard.level !== "on" ? guard.level : null;
  if (!safe && guardLevel === null) return null;
  // Without an App, the top bar names safe mode only; the banner sums up the Guard switches.
  return (
    <span
      data-testid="switches-state"
      className="inline-flex h-6 items-center gap-2 rounded-control border border-sev-medium border-dashed px-2 caption-1 text-sev-medium"
    >
      {safe ? t("switches.state") : null}
      {guardLevel ? <span>{t("switches.state.guard", { level: t(`switches.level.${guardLevel}`) })}</span> : null}
    </span>
  );
}
