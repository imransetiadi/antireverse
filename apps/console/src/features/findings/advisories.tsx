import type { ListFindingsResponse } from "@antireverse/protocol";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

/** How old the list of known vulnerabilities is that the Findings were made from; an older API does not say. */
export type Advisories = ListFindingsResponse["advisories"];

/**
 * When the list of known vulnerabilities was loaded (slice 65, D-534): one quiet line while it is fresh. When it was
 * never loaded, or not for three days, a warning: an empty page then does not mean that nothing is known. Of one
 * Build (`oneBuild`) no date is told while the list is fresh: a Build that is not the newest any more is not compared
 * with later lists, and the page does not know whether it is.
 */
export function AdvisoriesAge({
  advisories,
  headingLevel = 2,
  oneBuild = false,
}: {
  advisories: Advisories;
  headingLevel?: 2 | 3;
  oneBuild?: boolean;
}) {
  if (advisories === undefined) return null;
  const loaded = advisories.loaded_at === null ? null : formatDateTime(advisories.loaded_at);
  if (!advisories.outdated && loaded !== null) {
    return (
      <p data-testid={oneBuild ? "advisories-newest-build" : "advisories-loaded"} className="body-5 text-fg-muted">
        {oneBuild ? t("advisories.newestBuild") : t("advisories.loaded", { at: loaded.text })}
      </p>
    );
  }
  const Heading = headingLevel === 2 ? "h2" : "h3";
  return (
    <section
      aria-labelledby="advisories-outdated-title"
      data-testid="advisories-outdated"
      className="flex flex-col gap-2 rounded-card border border-sev-medium bg-surface-raised px-4 py-3"
    >
      <Heading id="advisories-outdated-title" className="heading-6 text-fg">
        {t(loaded === null ? "advisories.never" : "advisories.old")}
      </Heading>
      <p className="body-4 text-fg">
        {loaded === null ? t("advisories.never.body") : t("advisories.old.body", { at: loaded.text })}
      </p>
      <p className="body-5 text-fg-muted">{t("advisories.operator")}</p>
    </section>
  );
}
