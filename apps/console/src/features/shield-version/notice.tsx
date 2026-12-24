import type { EnvironmentShieldVersions } from "@antireverse/protocol";
import Link from "next/link";
import { ROUTES, SHIELD_VERSIONS_ID } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";
import { type ExposedEnvironment, exposure } from "./judge.ts";

/** An Environment names so many of its versions, the newest; the rest is a number (D-429). */
const NAMED = 3;

function sentence({ environment, versions }: ExposedEnvironment): string {
  const named = versions.slice(0, NAMED).join(", ");
  const more = versions.length - NAMED;
  return more > 0
    ? t("shieldVersion.exposed.more", { environment, versions: named, count: more })
    : t("shieldVersion.exposed", { environment, versions: named });
}

/**
 * Under the tabs of every page of an App (slice 56, D-424): each Environment that runs a Shield with a known security
 * hole, what the holes were, and the way to the versions and the install command. One line for each Environment and one
 * for each hole, however many versions report: whoever holds a Shield key can name ten. Nothing otherwise, also when
 * the versions could not be read.
 */
export function ShieldVersionNotice({
  appId,
  versions,
  listed = false,
  now = Date.now(),
}: {
  appId: string;
  versions: readonly EnvironmentShieldVersions[] | null;
  /** On the page that lists the versions: the link goes down this page and keeps its address. */
  listed?: boolean;
  now?: number;
}) {
  const { environments, releases } = exposure(versions ?? [], now);
  if (environments.length === 0) return null;
  return (
    <section
      aria-labelledby="shield-version-notice-title"
      data-testid="shield-version-notice"
      className="flex flex-col gap-2 rounded-card border border-sev-medium bg-surface-raised px-4 py-3"
    >
      <h2 id="shield-version-notice-title" className="heading-6 text-fg">
        {t("shieldVersion.title")}
      </h2>
      <ul className="flex list-none flex-col gap-0.5">
        {environments.map((exposed) => (
          <li key={exposed.environment} data-testid="shield-version-exposed" className="body-4 text-fg">
            {sentence(exposed)}
          </li>
        ))}
      </ul>
      {releases.map((release) => (
        <p key={release.version} data-testid="shield-version-hole" className="body-5 text-fg-muted">
          {t("shieldVersion.closed", { version: release.version, what: t(release.what) })}
        </p>
      ))}
      <p>
        <Link
          href={listed ? `#${SHIELD_VERSIONS_ID}` : ROUTES.shieldVersions(appId)}
          className="body-4 text-fg underline underline-offset-2"
        >
          {t("shieldVersion.how")}
        </Link>
      </p>
    </section>
  );
}

/** The same in the list of Apps: a word that leads to the versions of an App with a known hole. */
export function ShieldUpgradeLink({
  appId,
  appName,
  versions,
  now = Date.now(),
}: {
  appId: string;
  appName: string;
  versions: readonly EnvironmentShieldVersions[] | null;
  now?: number;
}) {
  if (exposure(versions ?? [], now).environments.length === 0) return null;
  return (
    <Link
      href={ROUTES.shieldVersions(appId)}
      data-testid="app-shield-upgrade"
      aria-label={t("shieldVersion.link.for", { app: appName })}
      className="text-sev-medium"
    >
      {t("shieldVersion.title")}
    </Link>
  );
}
