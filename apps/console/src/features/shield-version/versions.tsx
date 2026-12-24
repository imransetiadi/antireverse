import { type EnvironmentShieldVersions, runningVersions } from "@antireverse/protocol";
import { EnvironmentTag } from "@/components/environment-tag.tsx";
import { Snippet } from "@/components/snippet.tsx";
import { SHIELD_INSTALL } from "@/features/apps/shield-snippet.ts";
import { formatDateTime } from "@/lib/format.ts";
import { RELEASED_VERSION, SHIELD_SECURITY_RELEASES, type ShieldSecurityRelease } from "@/lib/released-version.ts";
import { SHIELD_VERSIONS_ID } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";
import { judgeShieldVersion, type ShieldVerdict } from "./judge.ts";

const COLUMNS = [
  "shieldVersion.col.environment",
  "shieldVersion.col.version",
  "shieldVersion.col.first",
  "shieldVersion.col.last",
  "shieldVersion.col.state",
] as const;
const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";

type State = ShieldVerdict["kind"] | "gone";

const STATE_TEXT = {
  hole: "shieldVersion.state.hole",
  older: "shieldVersion.state.older",
  newest: "shieldVersion.state.newest",
  newer: "shieldVersion.state.newer",
  gone: "shieldVersion.state.gone",
} as const satisfies Record<State, string>;

function Time({ at }: { at: string }) {
  const time = formatDateTime(at);
  return <time dateTime={time.iso}>{`${time.text} UTC`}</time>;
}

/**
 * On the set-up page (slice 56): each Shield version that the App's Environments reported, when it was first and last
 * seen, and what it means; with the command that installs the newest while something older runs. Nothing while no
 * version was reported.
 */
export function ShieldVersions({
  appName,
  versions,
  security = SHIELD_SECURITY_RELEASES,
  now = Date.now(),
}: {
  appName: string;
  versions: readonly EnvironmentShieldVersions[] | null;
  /** Tests only: other releases that closed a hole. */
  security?: readonly ShieldSecurityRelease[];
  now?: number;
}) {
  if (versions === null || versions.length === 0) return null;
  const rows = versions.flatMap(({ environment, versions: reported }) => {
    const running = runningVersions(reported, now);
    return reported.map((entry) => ({
      ...entry,
      environment,
      state: (running.includes(entry)
        ? judgeShieldVersion(entry.version, RELEASED_VERSION, security).kind
        : "gone") as State,
    }));
  });
  const upgrade = rows.some((row) => row.state === "hole" || row.state === "older");
  const caption = t("shieldVersion.caption", { app: appName });
  return (
    <section id={SHIELD_VERSIONS_ID} aria-labelledby="shield-versions-title" className="flex flex-col gap-3">
      <h2 id="shield-versions-title" className="heading-4">
        {t("shieldVersion.list")}
      </h2>
      <p className="max-w-3xl text-fg-muted">{t("shieldVersion.lead", { app: appName })}</p>
      <section
        aria-label={caption}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
        tabIndex={0}
        className="overflow-x-auto"
      >
        <table className="w-full border-collapse text-start body-5">
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr className="border-border border-b">
              {COLUMNS.map((column) => (
                <th key={column} scope="col" className={HEAD}>
                  {t(column)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={`${row.environment}:${row.version}`}
                data-testid="shield-version-row"
                data-state={row.state}
                className="border-border border-b"
              >
                <td className={CELL}>
                  <EnvironmentTag environment={row.environment} />
                </td>
                <th scope="row" className={`${CELL} text-start code-3 whitespace-nowrap`}>
                  {row.version}
                </th>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  <Time at={row.first_seen_at} />
                </td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  <Time at={row.last_seen_at} />
                </td>
                <td className={`${CELL} ${row.state === "gone" ? "text-fg-muted" : "text-fg"}`}>
                  {t(STATE_TEXT[row.state], row.state === "older" ? { version: RELEASED_VERSION } : {})}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {upgrade ? (
        <div className="flex flex-col gap-1">
          <Snippet label={t("shieldVersion.install")} code={SHIELD_INSTALL} />
          <p className="body-5 text-fg-muted">{t("shieldVersion.install.help")}</p>
        </div>
      ) : null}
    </section>
  );
}
