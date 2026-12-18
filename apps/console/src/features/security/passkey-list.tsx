import type { PasskeysResponse } from "@antireverse/protocol";
import { removePasskeyAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";

/** The member's passkeys (slice 24b): a name and two times each, never anything of the credential. */
export function PasskeyList({ passkeys }: { passkeys: PasskeysResponse["passkeys"] }) {
  if (passkeys.length === 0) {
    return (
      <p data-testid="passkeys-empty" className="text-fg-muted">
        {t("security.passkeys.empty")}
      </p>
    );
  }
  return (
    <section
      // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
      tabIndex={0}
      aria-label={t("security.passkeys.caption")}
      className="overflow-x-auto"
    >
      <table className="w-full border-collapse text-start body-5">
        <caption className="sr-only">{t("security.passkeys.caption")}</caption>
        <thead>
          <tr className="border-border border-b">
            <th scope="col" className={HEAD}>
              {t("security.col.name")}
            </th>
            <th scope="col" className={HEAD}>
              {t("security.col.added")}
            </th>
            <th scope="col" className={HEAD}>
              {t("security.col.used")}
            </th>
            <th scope="col" className={HEAD}>
              {t("security.col.actions")}
            </th>
          </tr>
        </thead>
        <tbody>
          {passkeys.map((passkey) => {
            const added = formatDateTime(passkey.created_at);
            const used = passkey.last_used_at === null ? null : formatDateTime(passkey.last_used_at);
            return (
              <tr key={passkey.id} data-testid="passkey-row" className="border-border border-b">
                <th scope="row" className={`${CELL} break-all text-start title-5 text-fg`}>
                  {passkey.name}
                </th>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  <time dateTime={added.iso}>{added.text}</time>
                </td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  {used === null ? t("security.never") : <time dateTime={used.iso}>{used.text}</time>}
                </td>
                <td className={CELL}>
                  <form action={removePasskeyAction}>
                    <input type="hidden" name="passkey" value={passkey.id} />
                    <Button
                      type="submit"
                      variant="secondary"
                      aria-label={t("security.remove.label", { name: passkey.name })}
                    >
                      {t("security.remove")}
                    </Button>
                  </form>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
