import type { MemberRole, Organization, OrganizationDeletion, SwitchesResponse } from "@antireverse/protocol";
import Link from "next/link";
import type { ReactNode } from "react";
import { signOutAction } from "@/app/actions.ts";
import { DeletionBanner } from "@/features/data-controls/deletion-banner.tsx";
import { SwitchesBanner, SwitchesState } from "@/features/switches/banner.tsx";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";
import { BrandMark } from "./brand-mark.tsx";
import { Button } from "./button.tsx";

/** The top-level screen a page belongs to; its navigation entry is marked as current. */
export type ShellSection =
  | "apps"
  | "members"
  | "keys"
  | "security"
  | "incidents"
  | "findings"
  | "targets"
  | "rules"
  | "campaigns"
  | "alerts"
  | "allowlist"
  | "audit"
  | "usage"
  | "billing"
  | "data";

// The current entry is carried by `aria-current`, its weight and a solid underline — not by colour alone.
const NAV_LINK = "inline-flex h-8 items-center px-1 pointer-coarse:h-12";
const NAV_CURRENT = "heading-6 text-fg decoration-2 decoration-primary";

function NavLink({
  section,
  current,
  href,
  label,
}: {
  section: ShellSection;
  current?: ShellSection | undefined;
  href: string;
  label: string;
}) {
  const isCurrent = section === current;
  return (
    <Link
      href={href}
      aria-current={isCurrent ? "page" : undefined}
      data-testid={`nav-${section}`}
      className={`${NAV_LINK} ${isCurrent ? NAV_CURRENT : ""}`.trim()}
    >
      {label}
    </Link>
  );
}

interface AppShellProps {
  /**
   * The Organization of the session; without it (and without a pending deletion) the bar shows the brand only. Null
   * while its deletion is pending: the API no longer names it.
   */
  organization?: (Organization & { role?: MemberRole; person?: string }) | null | undefined;
  /**
   * The pending deletion of the session's Organization (slice 18b): a banner above the bar says when the data is
   * erased and links to Data controls. The navigation and sign-out stay.
   */
  deletion?: OrganizationDeletion | null | undefined;
  /**
   * The kill switches in force for the Organization (slice 18i, step F), and the App the page is of: the banner above
   * the bar while one holds, and the safe-mode state in the bar. Null when they could not be read.
   */
  switches?: { state: SwitchesResponse; appId?: string | undefined } | null | undefined;
  /** `narrow` for a single form, `wide` for lists and tables. */
  width?: "narrow" | "wide";
  /** The navigation entry to mark as current. */
  current?: ShellSection | undefined;
  children: ReactNode;
}

/** The top bar (48 px: brand, Organization, navigation, settings, sign-out) and the main region. */
export function AppShell({ organization, deletion, switches, width = "wide", current, children }: AppShellProps) {
  const signedIn = Boolean(organization) || Boolean(deletion);
  // A Member reaches only what their App grants open (slice 26); the pages of the Organization itself stay out of
  // their bar. The API refuses them anyway.
  const scoped = organization?.role === "member";
  return (
    <>
      <DeletionBanner deletion={deletion} />
      <SwitchesBanner switches={switches?.state} appId={switches?.appId} />
      <header className="flex min-h-12 flex-wrap items-center gap-x-4 gap-y-1 border-border border-b bg-bg px-4 py-2">
        <span data-testid="brand" className="inline-flex items-center gap-2 heading-6 text-fg">
          <BrandMark />
          {t("brand")}
        </span>
        {signedIn ? (
          <>
            <span className="min-w-0 flex-1 basis-24 text-fg-muted">
              {organization ? (
                <>
                  <span className="sr-only">{t("session.organization")} </span>
                  <span data-testid="organization-name">{organization.name}</span>{" "}
                  <Link href={ROUTES.chooseOrganization} className="body-5" data-testid="switch-organization">
                    {t("session.switch")}
                  </Link>
                </>
              ) : null}
            </span>
            {switches ? <SwitchesState switches={switches.state} appId={switches.appId} /> : null}
            <nav aria-label={t("nav.main")} className="flex flex-wrap items-center gap-3">
              <NavLink section="apps" current={current} href={ROUTES.apps} label={t("nav.apps")} />
              <NavLink section="incidents" current={current} href={ROUTES.incidents()} label={t("nav.incidents")} />
              <NavLink section="findings" current={current} href={ROUTES.findings()} label={t("nav.findings")} />
            </nav>
            <nav aria-label={t("nav.prove")} className="flex flex-wrap items-center gap-3">
              <NavLink section="targets" current={current} href={ROUTES.targets} label={t("nav.targets")} />
              {scoped ? null : (
                <NavLink section="rules" current={current} href={ROUTES.rulesOfEngagement} label={t("nav.rules")} />
              )}
              <NavLink section="campaigns" current={current} href={ROUTES.campaigns} label={t("nav.campaigns")} />
            </nav>
            <nav aria-label={t("nav.settings")} className="flex flex-wrap items-center gap-3">
              <NavLink section="alerts" current={current} href={ROUTES.alerts()} label={t("nav.alerts")} />
              <NavLink section="allowlist" current={current} href={ROUTES.allowlist()} label={t("nav.allowlist")} />
              {scoped ? null : (
                <>
                  <NavLink section="members" current={current} href={ROUTES.members} label={t("nav.members")} />
                  <NavLink section="keys" current={current} href={ROUTES.keys} label={t("nav.keys")} />
                </>
              )}
              {/* A person's own passkeys and sessions: everyone's, whatever their role (slice 26i). */}
              <NavLink section="security" current={current} href={ROUTES.security} label={t("nav.security")} />
              {scoped ? null : (
                <>
                  <NavLink section="audit" current={current} href={ROUTES.audit()} label={t("nav.audit")} />
                  <NavLink section="usage" current={current} href={ROUTES.usage()} label={t("nav.usage")} />
                  <NavLink section="billing" current={current} href={ROUTES.billing} label={t("nav.billing")} />
                  <NavLink section="data" current={current} href={ROUTES.dataControls()} label={t("nav.data")} />
                </>
              )}
            </nav>
            <form action={signOutAction}>
              <Button type="submit" variant="quiet">
                {t("session.signout")}
              </Button>
            </form>
          </>
        ) : null}
      </header>
      <main
        id="content"
        // Whose page this is: what one person typed is not brought back for another (features/security/kept-change.tsx).
        data-session={organization ? `${organization.id} ${organization.person ?? ""}` : undefined}
        className={`mx-auto flex w-full flex-1 flex-col gap-6 px-4 py-6 ${width === "narrow" ? "max-w-xl" : "max-w-6xl"}`}
      >
        {children}
      </main>
    </>
  );
}
