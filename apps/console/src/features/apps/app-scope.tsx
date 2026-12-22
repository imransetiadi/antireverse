import { t } from "@/lib/t.ts";

/** An App as the pickers and columns of slice 26h2 need it. */
export interface AppChoice {
  id: string;
  name: string;
}

/** What a tagged row applies to: the App's name (or its id, for an App the page does not know), else the Organization. */
export function appScopeText(apps: readonly AppChoice[], appId: string | null): string {
  if (appId === null) return t("appScope.org");
  return apps.find((app) => app.id === appId)?.name ?? appId;
}

/**
 * The "applies to" picker of a resource that can be tagged to an App (slice 26f, 26h2): the whole Organization, or one
 * of its Apps. A Member can only tag to an App, so `orgOption` is false for them.
 */
export function AppSelect({
  id,
  apps,
  help,
  orgOption = true,
  defaultValue = "",
}: {
  id: string;
  apps: readonly AppChoice[];
  help: string;
  orgOption?: boolean;
  defaultValue?: string | undefined;
}) {
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="title-4 text-fg">
        {t("appScope.label")}
      </label>
      <select
        id={id}
        name="app"
        defaultValue={defaultValue}
        aria-describedby={`${id}-help`}
        required={!orgOption}
        className="rounded-control border border-border-strong bg-bg px-3 py-2 text-fg"
      >
        {orgOption ? <option value="">{t("appScope.org")}</option> : null}
        {apps.map((app) => (
          <option key={app.id} value={app.id}>
            {app.name}
          </option>
        ))}
      </select>
      <p id={`${id}-help`} className="body-5 text-fg-muted">
        {help}
      </p>
    </div>
  );
}
