import type { MeResponse } from "@antireverse/protocol";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { answerInvitationAction, chooseOrganizationAction, signOutAction } from "@/app/actions.ts";
import { AppShell } from "@/components/app-shell.tsx";
import { Button } from "@/components/button.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { ClaimOrganizationForm } from "@/features/onboarding/claim-organization-form.tsx";
import { CreateOrganizationForm } from "@/features/onboarding/create-organization-form.tsx";
import { getMe, UnauthorizedError } from "@/lib/api.ts";
import { isActionRequest } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { readChosenOrganization, readSessionToken } from "@/lib/session.ts";
import { t } from "@/lib/t.ts";

// In full: the template of the root layout is not for what stands beside it.
export const metadata: Metadata = { title: { absolute: `${t("onboarding.title")} · ${t("meta.title")}` } };

// `/` — the Organizations of the signed-in person (slice 24a): open one, create one, or claim one made before user
// accounts. Without a session it goes to sign-in. With an Organization already open it goes to the Apps, unless the
// person came to switch (`?switch=1`). createOrganizationAction sets a cookie, which makes Next.js re-render this page
// inside the action's own POST; redirecting during that render would discard the admin key before it was shown, so
// the redirects apply to ordinary requests only.
interface HomeProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

export default async function OnboardingPage({ searchParams }: HomeProps) {
  const token = await readSessionToken();
  if (!token) redirect(ROUTES.signIn);
  const action = await isActionRequest();

  let me: MeResponse;
  try {
    me = await getMe(token);
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    throw error;
  }

  const { switch: switched, closed } = await searchParams;
  const switching = switched === "1";
  const chosen = await readChosenOrganization();
  if (!action && !switching && me.organizations.some((organization) => organization.id === chosen)) {
    redirect(ROUTES.apps);
  }

  return (
    <AppShell width="narrow">
      <PageHeader title={t("onboarding.title")} />
      <p className="text-fg-muted">{t("onboarding.lead")}</p>
      {closed === "deletion" ? (
        <p role="status" data-testid="organization-closed">
          {t("onboarding.closed.deletion")}
        </p>
      ) : null}
      <p data-testid="signed-in-as" className="break-words text-fg-muted">
        {t("onboarding.signed_in", { email: me.user.email })}
      </p>
      {me.invitations.length > 0 ? (
        <section aria-labelledby="invited" className="flex flex-col gap-3" data-testid="invitation-section">
          <h2 id="invited" className="heading-6">
            {t("invitations.title")}
          </h2>
          <p className="text-fg-muted">{t("invitations.lead")}</p>
          <ul className="flex flex-col gap-2" data-testid="invitation-list">
            {me.invitations.map((invitation) => (
              <li key={invitation.id} className="flex flex-wrap items-center justify-between gap-3">
                <span className="min-w-0 break-words">
                  {invitation.organization.name}{" "}
                  <span className="body-5 text-fg-muted">{t(`members.role.${invitation.role}` as const)}</span>
                </span>
                <span className="flex flex-wrap gap-2">
                  <form action={answerInvitationAction}>
                    <input type="hidden" name="invitation" value={invitation.id} />
                    <input type="hidden" name="answer" value="accept" />
                    <Button type="submit" wraps>
                      {t("invitations.accept", { organization: invitation.organization.name })}
                    </Button>
                  </form>
                  <form action={answerInvitationAction}>
                    <input type="hidden" name="invitation" value={invitation.id} />
                    <input type="hidden" name="answer" value="decline" />
                    <Button
                      type="submit"
                      variant="secondary"
                      aria-label={t("invitations.decline.label", { organization: invitation.organization.name })}
                    >
                      {t("invitations.decline")}
                    </Button>
                  </form>
                </span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {me.organizations.length > 0 ? (
        <section aria-labelledby="mine" className="flex flex-col gap-3">
          <h2 id="mine" className="heading-6">
            {t("onboarding.mine")}
          </h2>
          <ul className="flex flex-col gap-2" data-testid="organization-list">
            {me.organizations.map((organization) => (
              <li key={organization.id} className="flex flex-wrap items-center justify-between gap-3">
                <span className="min-w-0 break-words">
                  {organization.name}{" "}
                  <span className="body-5 text-fg-muted">{t(`members.role.${organization.role}` as const)}</span>
                </span>
                <form action={chooseOrganizationAction}>
                  <input type="hidden" name="organization" value={organization.id} />
                  <Button type="submit" variant="secondary" wraps>
                    {t("onboarding.open", { organization: organization.name })}
                  </Button>
                </form>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <section aria-labelledby="create" className="flex flex-col gap-3">
        <h2 id="create" className="heading-6">
          {t("onboarding.create")}
        </h2>
        <CreateOrganizationForm />
      </section>
      <section aria-labelledby="claim" className="flex flex-col gap-3">
        <h2 id="claim" className="heading-6">
          {t("claim.title")}
        </h2>
        <p className="text-fg-muted">{t("claim.lead")}</p>
        <ClaimOrganizationForm />
      </section>
      <form action={signOutAction}>
        <Button type="submit" variant="quiet">
          {t("session.signout")}
        </Button>
      </form>
    </AppShell>
  );
}
