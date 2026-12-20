import type { ApiKeysResponse } from "@antireverse/protocol";
import { revokeKeyAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";

type Status = "active" | "expired" | "revoked";

function statusOf(key: ApiKeysResponse["keys"][number], at: number): Status {
  if (key.revoked_at !== null) return "revoked";
  if (key.expires_at !== null && Date.parse(key.expires_at) <= at) return "expired";
  return "active";
}

/**
 * The Organization's keys (slice 24c2): each as its prefix and last four characters, never the key. An Owner
 * (`canManage`) can revoke an admin key that is still active; a Shield key is revoked with its App.
 */
export function KeyList({
  organization,
  keys,
  apps = [],
  canManage,
  at,
}: {
  organization: string;
  keys: ApiKeysResponse["keys"];
  /** The Organization's Apps, to name the App of a key made for one (slice 26h1). */
  apps?: { id: string; name: string }[];
  canManage: boolean;
  /** The time the page is rendered at, in milliseconds. */
  at: number;
}) {
  if (keys.length === 0) {
    return (
      <p data-testid="keys-empty" className="text-fg-muted">
        {t("keys.empty")}
      </p>
    );
  }
  return (
    <section
      // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
      tabIndex={0}
      aria-label={t("keys.caption", { organization })}
      className="overflow-x-auto"
    >
      <table className="w-full border-collapse text-start body-5">
        <caption className="sr-only">{t("keys.caption", { organization })}</caption>
        <thead>
          <tr className="border-border border-b">
            <th scope="col" className={HEAD}>
              {t("keys.col.name")}
            </th>
            <th scope="col" className={HEAD}>
              {t("keys.col.kind")}
            </th>
            <th scope="col" className={HEAD}>
              {t("keys.col.key")}
            </th>
            <th scope="col" className={HEAD}>
              {t("keys.col.created")}
            </th>
            <th scope="col" className={HEAD}>
              {t("keys.col.expires")}
            </th>
            <th scope="col" className={HEAD}>
              {t("keys.col.status")}
            </th>
            {canManage ? (
              <th scope="col" className={HEAD}>
                {t("keys.col.actions")}
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody>
          {keys.map((key) => {
            const status = statusOf(key, at);
            const created = formatDateTime(key.created_at);
            const expires = key.expires_at === null ? null : formatDateTime(key.expires_at);
            const name = key.name ?? t("keys.unnamed");
            return (
              <tr key={key.id} data-testid="key-row" data-status={status} className="border-border border-b">
                <th scope="row" className={`${CELL} break-all text-start title-5 text-fg`}>
                  {name}
                </th>
                <td className={CELL}>
                  {key.kind === "admin"
                    ? key.app_id === null
                      ? t("keys.kind.admin")
                      : t("keys.kind.admin.app", { app: apps.find((app) => app.id === key.app_id)?.name ?? key.app_id })
                    : t("keys.kind.shield", { environment: key.environment ?? "" })}
                </td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  {key.prefix}…{key.last4}
                </td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  <time dateTime={created.iso}>{created.text}</time>
                </td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  {expires === null ? t("keys.never") : <time dateTime={expires.iso}>{expires.text}</time>}
                </td>
                <td className={CELL}>{t(`keys.status.${status}` as const)}</td>
                {canManage ? (
                  <td className={CELL}>
                    {key.kind === "admin" && status === "active" ? (
                      <form action={revokeKeyAction}>
                        <input type="hidden" name="key" value={key.id} />
                        <Button type="submit" variant="secondary" aria-label={t("keys.revoke.label", { name })}>
                          {t("keys.revoke")}
                        </Button>
                      </form>
                    ) : null}
                  </td>
                ) : null}
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
