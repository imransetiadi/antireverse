import { type AppGrant, MEMBER_ROLES, type MemberRole, type MembersResponse } from "@antireverse/protocol";
import {
  changeMemberRoleAction,
  removeMemberAction,
  resetMemberPasskeysAction,
  setMemberAppAction,
} from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";
const SELECT = "rounded-control border border-border-strong bg-bg px-2 py-1 text-fg";

const roleLabel = (role: MemberRole): string => t(`members.role.${role}` as const);

/**
 * The members of the Organization, oldest first (slice 24a). An Owner (`canManage`, slice 24c1) also changes roles and
 * removes members; everyone else only reads. The API decides what each person may do; this only hides what it refuses.
 */
export function MemberList({
  organization,
  members,
  canManage,
  apps = [],
  grants = {},
}: {
  organization: string;
  members: MembersResponse["members"];
  canManage: boolean;
  /** The Organization's Apps, for the per-App access panel of a Member (slice 26b). */
  apps?: ReadonlyArray<{ id: string; name: string }>;
  /** Each Member's grants, by user id. */
  grants?: Readonly<Record<string, ReadonlyArray<AppGrant>>>;
}) {
  if (members.length === 0) {
    return (
      <p data-testid="members-empty" className="text-fg-muted">
        {t("members.empty")}
      </p>
    );
  }
  const caption = t("members.caption", { organization });
  return (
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
            <th scope="col" className={HEAD}>
              {t("members.col.email")}
            </th>
            <th scope="col" className={HEAD}>
              {t("members.col.role")}
            </th>
            <th scope="col" className={HEAD}>
              {t("members.col.joined")}
            </th>
            {canManage ? (
              <th scope="col" className={HEAD}>
                {t("members.col.actions")}
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody>
          {members.map((member) => {
            const joined = formatDateTime(member.created_at);
            return (
              <tr key={member.user_id} data-testid="member-row" className="border-border border-b">
                <th scope="row" className={`${CELL} break-all text-start title-5 text-fg`}>
                  {member.email}
                </th>
                <td className={CELL} data-testid="member-role">
                  {roleLabel(member.role)}
                </td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  <time dateTime={joined.iso}>{joined.text}</time>
                </td>
                {canManage ? (
                  <td className={CELL}>
                    <div className="flex flex-wrap items-center gap-2">
                      <form action={changeMemberRoleAction} className="flex items-center gap-2">
                        <input type="hidden" name="member" value={member.user_id} />
                        <select
                          name="role"
                          defaultValue={member.role}
                          className={SELECT}
                          aria-label={t("members.role.change", { email: member.email })}
                        >
                          {MEMBER_ROLES.map((role) => (
                            <option key={role} value={role}>
                              {roleLabel(role)}
                            </option>
                          ))}
                        </select>
                        <Button
                          type="submit"
                          variant="secondary"
                          aria-label={t("members.role.save.label", { email: member.email })}
                        >
                          {t("members.role.save")}
                        </Button>
                      </form>
                      <form action={resetMemberPasskeysAction}>
                        <input type="hidden" name="member" value={member.user_id} />
                        <Button
                          type="submit"
                          variant="secondary"
                          aria-label={t("members.passkeys.reset.label", { email: member.email })}
                        >
                          {t("members.passkeys.reset")}
                        </Button>
                      </form>
                      <form action={removeMemberAction}>
                        <input type="hidden" name="member" value={member.user_id} />
                        <Button
                          type="submit"
                          variant="secondary"
                          aria-label={t("members.remove.label", { email: member.email })}
                        >
                          {t("members.remove")}
                        </Button>
                      </form>
                    </div>
                    {member.role === "member" ? (
                      <AppAccess
                        email={member.email}
                        userId={member.user_id}
                        apps={apps}
                        grants={grants[member.user_id] ?? []}
                      />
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

/** A Member's role on each App, one select per App (slice 26b). A Member reaches only the Apps listed here. */
function AppAccess({
  email,
  userId,
  apps,
  grants,
}: {
  email: string;
  userId: string;
  apps: ReadonlyArray<{ id: string; name: string }>;
  grants: ReadonlyArray<AppGrant>;
}) {
  return (
    <details data-testid="member-apps" className="mt-2">
      <summary className="cursor-pointer text-fg-muted">{t("members.apps.summary", { count: grants.length })}</summary>
      {grants.length === 0 ? <p className="text-fg-muted">{t("members.apps.none")}</p> : null}
      {apps.length === 0 ? <p className="text-fg-muted">{t("members.apps.empty")}</p> : null}
      <ul className="mt-2 flex flex-col gap-2">
        {apps.map((app) => (
          <li key={app.id}>
            <form action={setMemberAppAction} className="flex flex-wrap items-center gap-2">
              <input type="hidden" name="member" value={userId} />
              <input type="hidden" name="app" value={app.id} />
              <span className="title-5 text-fg">{app.name}</span>
              <select
                name="role"
                defaultValue={grants.find((grant) => grant.app_id === app.id)?.role ?? "none"}
                className={SELECT}
                aria-label={t("members.apps.role", { email, app: app.name })}
              >
                <option value="none">{t("members.apps.role.none")}</option>
                <option value="viewer">{t("members.apps.role.viewer")}</option>
                <option value="admin">{t("members.apps.role.admin")}</option>
              </select>
              <Button
                type="submit"
                variant="secondary"
                aria-label={t("members.apps.save.label", { email, app: app.name })}
              >
                {t("members.apps.save")}
              </Button>
            </form>
          </li>
        ))}
      </ul>
    </details>
  );
}
