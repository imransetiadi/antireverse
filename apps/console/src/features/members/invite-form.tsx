import { INVITABLE_ROLES } from "@antireverse/protocol";
import { inviteMemberAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { Input } from "@/components/input.tsx";
import { t } from "@/lib/t.ts";

/**
 * An Owner invites an address as Admin, Viewer or Member (slice 24c1; a Member and their Apps, 26d). Nothing is mailed: the person signs in with that
 * address and answers the invitation on the first page they see. The role Owner is never invited: an Owner promotes.
 */
export function InviteForm({ apps = [] }: { apps?: ReadonlyArray<{ id: string; name: string }> }) {
  return (
    <section aria-labelledby="invite" className="flex flex-col gap-3">
      <h2 id="invite" className="heading-6">
        {t("members.invite.title")}
      </h2>
      <p className="text-fg-muted">{t("members.invite.lead")}</p>
      <form action={inviteMemberAction} className="flex flex-col gap-4" data-testid="invite-form">
        <Input
          id="invite-email"
          name="email"
          type="email"
          label={t("members.invite.email")}
          autoComplete="off"
          spellCheck={false}
          required
        />
        <div className="flex flex-col gap-1">
          <label htmlFor="invite-role" className="title-4 text-fg">
            {t("members.invite.role")}
          </label>
          <select
            id="invite-role"
            name="role"
            defaultValue="viewer"
            className="rounded-control border border-border-strong bg-bg px-3 py-2 text-fg"
          >
            {INVITABLE_ROLES.map((role) => (
              <option key={role} value={role}>
                {t(`members.role.${role}` as const)}
              </option>
            ))}
          </select>
        </div>
        {apps.length === 0 ? null : (
          <fieldset className="flex flex-col gap-2" data-testid="invite-apps">
            <legend className="title-4 text-fg">{t("members.invite.apps")}</legend>
            <p className="text-fg-muted">{t("members.invite.apps.lead")}</p>
            {apps.map((app) => (
              <div key={app.id} className="flex flex-wrap items-center gap-2">
                <label htmlFor={`invite-app-${app.id}`} className="title-5 text-fg">
                  {app.name}
                </label>
                <select
                  id={`invite-app-${app.id}`}
                  name={`grant_${app.id}`}
                  defaultValue="none"
                  className="rounded-control border border-border-strong bg-bg px-2 py-1 text-fg"
                >
                  <option value="none">{t("members.apps.role.none")}</option>
                  <option value="viewer">{t("members.apps.role.viewer")}</option>
                  <option value="admin">{t("members.apps.role.admin")}</option>
                </select>
              </div>
            ))}
          </fieldset>
        )}
        <div>
          <Button type="submit">{t("members.invite.submit")}</Button>
        </div>
      </form>
    </section>
  );
}
