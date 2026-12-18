import type { InvitationsResponse } from "@antireverse/protocol";
import { revokeInvitationAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";

/** The pending invitations of the Organization (slice 24c1); an Owner (`canManage`) can revoke them. */
export function InvitationList({
  organization,
  invitations,
  canManage,
}: {
  organization: string;
  invitations: InvitationsResponse["invitations"];
  canManage: boolean;
}) {
  return (
    <section aria-labelledby="pending" className="flex flex-col gap-3">
      <h2 id="pending" className="heading-6">
        {t("members.invitations.title")}
      </h2>
      {invitations.length === 0 ? (
        <p data-testid="invitations-empty" className="text-fg-muted">
          {t("members.invitations.empty")}
        </p>
      ) : (
        <section
          // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
          tabIndex={0}
          aria-label={t("members.invitations.caption", { organization })}
          className="overflow-x-auto"
        >
          <table className="w-full border-collapse text-start body-5">
            <caption className="sr-only">{t("members.invitations.caption", { organization })}</caption>
            <thead>
              <tr className="border-border border-b">
                <th scope="col" className={HEAD}>
                  {t("members.col.email")}
                </th>
                <th scope="col" className={HEAD}>
                  {t("members.col.role")}
                </th>
                <th scope="col" className={HEAD}>
                  {t("members.invitations.expires")}
                </th>
                {canManage ? (
                  <th scope="col" className={HEAD}>
                    {t("members.col.actions")}
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {invitations.map((invitation) => {
                const expires = formatDateTime(invitation.expires_at);
                return (
                  <tr key={invitation.id} data-testid="invitation-row" className="border-border border-b">
                    <th scope="row" className={`${CELL} break-all text-start title-5 text-fg`}>
                      {invitation.email}
                    </th>
                    <td className={CELL}>{t(`members.role.${invitation.role}` as const)}</td>
                    <td className={`${CELL} code-3 whitespace-nowrap`}>
                      <time dateTime={expires.iso}>{expires.text}</time>
                    </td>
                    {canManage ? (
                      <td className={CELL}>
                        <form action={revokeInvitationAction}>
                          <input type="hidden" name="invitation" value={invitation.id} />
                          <Button
                            type="submit"
                            variant="secondary"
                            aria-label={t("members.invitations.revoke.label", { email: invitation.email })}
                          >
                            {t("members.invitations.revoke")}
                          </Button>
                        </form>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      )}
    </section>
  );
}
