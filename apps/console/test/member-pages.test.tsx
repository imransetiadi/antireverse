import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Slice 26i: what a Member reads on a page the API refuses to them. It used to be the outage screen ("The Airverse API
// did not answer"), or the Owner's controls. The real pages, with the API client, the session guard and the navigation
// replaced.
vi.mock("@/app/actions.ts", () => ({
  signOutAction: vi.fn(),
  eraseSubjectAction: vi.fn(),
  requestDeletionAction: vi.fn(),
  cancelDeletionAction: vi.fn(),
  updateRetentionAction: vi.fn(),
  createAllowlistEntryAction: vi.fn(),
  deleteAllowlistEntryAction: vi.fn(),
  createAlertChannelAction: vi.fn(),
  createTargetAction: vi.fn(),
}));
vi.mock("@/features/setup/load.ts", () => ({
  loadAppHints: vi.fn(async () => ({ setupDone: null, shieldVersions: null })),
}));
const guard = vi.hoisted(() => ({ session: null as unknown }));
vi.mock("@/lib/guard.ts", () => ({
  requireSession: vi.fn(async () => guard.session),
  requireSessionDuringDeletion: vi.fn(async () => guard.session),
}));
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  listApps: vi.fn(),
  getSwitches: vi.fn(),
  listIncidents: vi.fn(),
  listContainments: vi.fn(),
  listFindings: vi.fn(),
  listTargets: vi.fn(),
  getTarget: vi.fn(),
  getCurrentRulesOfEngagement: vi.fn(),
  listCampaigns: vi.fn(),
  listAlertChannels: vi.fn(),
  listAllowlist: vi.fn(),
  getRetention: vi.fn(),
}));
vi.mock("next/navigation", async (original) => ({
  ...(await original<typeof import("next/navigation")>()),
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
  useRouter: () => ({ refresh: vi.fn() }),
}));

import AppsPage from "@/app/apps/page.tsx";
import FindingsPage from "@/app/findings/page.tsx";
import IncidentsPage from "@/app/incidents/page.tsx";
import CampaignsPage from "@/app/prove/campaigns/page.tsx";
import TargetPage from "@/app/prove/targets/[targetId]/page.tsx";
import TargetsPage from "@/app/prove/targets/page.tsx";
import AlertSettingsPage from "@/app/settings/alerts/page.tsx";
import AllowlistPage from "@/app/settings/allowlist/page.tsx";
import DataControlsPage from "@/app/settings/data/page.tsx";
import { loadAppHints } from "@/features/setup/load.ts";
import * as api from "@/lib/api.ts";
import { RELEASED_VERSION } from "@/lib/released-version.ts";
import { ROUTES } from "@/lib/routes.ts";

const organization = { id: "org_0123456789abcdef01234567", name: "Acme", created_at: "2026-11-01T00:00:00.000Z" };
const as = (role: "member" | "viewer") => {
  guard.session = { key: "k", organization: { ...organization, role }, deletion: null };
};
const forbidden = () => new api.ApiError("GET failed with status 403: Forbidden", 403);
const props = { params: Promise.resolve({}), searchParams: Promise.resolve({}) } as never;

const LISTS = [
  ["Incidents", IncidentsPage],
  ["Findings", FindingsPage],
  ["Targets", TargetsPage],
  ["Campaigns", CampaignsPage],
  ["Alerts", AlertSettingsPage],
  ["Never block", AllowlistPage],
] as const;

beforeEach(() => {
  as("member");
  for (const refused of [
    api.getSwitches,
    api.listIncidents,
    api.listContainments,
    api.listFindings,
    api.listTargets,
    api.getTarget,
    api.getCurrentRulesOfEngagement,
    api.listCampaigns,
    api.listAlertChannels,
    api.listAllowlist,
    api.getRetention,
  ])
    vi.mocked(refused as () => Promise<never>)
      .mockReset()
      .mockRejectedValue(forbidden());
  vi.mocked(api.listApps).mockReset().mockResolvedValue({ apps: [] });
});

describe("a Member without a grant", () => {
  it.each(LISTS)("is told on %s that no App is shared with them, and whom to ask", async (_name, page) => {
    render(await (page as (props: never) => Promise<React.ReactElement>)(props));
    expect(screen.getByTestId("organization-name").textContent).toBe("Acme");
    expect(screen.getByTestId("no-app-access").textContent).toBe(
      "No App of this Organization is shared with you yet. Ask an Owner to give you access to one.",
    );
    expect(screen.queryByRole("form")).toBeNull();
    expect(document.querySelector("main form")).toBeNull();
  });

  it.each(LISTS)("leaves %s to the error screen for anyone else, and for any other failure", async (_name, page) => {
    const open = () => (page as (props: never) => Promise<unknown>)(props);
    as("viewer");
    await expect(open()).rejects.toThrow("403");
    as("member");
    for (const read of [
      api.listIncidents,
      api.listFindings,
      api.listTargets,
      api.listCampaigns,
      api.listAlertChannels,
      api.listAllowlist,
    ])
      vi.mocked(read as () => Promise<never>).mockRejectedValue(new api.ApiError("unreachable", 0));
    await expect(open()).rejects.toThrow("unreachable");
  });

  it("is told the same on Apps and is not offered a New App; everyone else is", async () => {
    const { unmount } = render(await AppsPage());
    expect(screen.getByTestId("no-app-access")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "New App" })).toBeNull();
    unmount();
    as("viewer");
    render(await AppsPage());
    expect(screen.queryByTestId("no-app-access")).toBeNull();
    expect(screen.getByRole("link", { name: "New App" })).toBeTruthy();
  });

  // Slice 56: whoever may see the App may see that its Shield has a known hole.
  it("sees in the list of Apps which one runs a Shield with a known hole, and no word at the others", async () => {
    const app = (n: number) => ({
      id: `app_0123456789abcdef0123456${n}`,
      name: `Shop ${n}`,
      created_at: "2026-11-01T00:00:00.000Z",
    });
    vi.mocked(api.listApps).mockResolvedValue({ apps: [app(1), app(2), app(3)] } as never);
    const at = "2026-12-24T08:00:00.000Z";
    vi.mocked(loadAppHints).mockImplementation(async (_key, appId) => {
      const version = appId === app(2).id ? "0.2.0" : RELEASED_VERSION;
      const reported = {
        environment: "production" as const,
        versions: [{ version, first_seen_at: at, last_seen_at: at }],
      };
      return { setupDone: 1, shieldVersions: appId === app(3).id ? null : [reported] };
    });
    render(await AppsPage());
    const links = screen.getAllByTestId("app-shield-upgrade");
    expect(links.map((link) => link.getAttribute("href"))).toEqual([ROUTES.shieldVersions(app(2).id)]);
    expect(links[0]?.closest("tr")?.textContent).toContain("Shop 2");
    vi.mocked(loadAppHints).mockImplementation(async () => ({ setupDone: null, shieldVersions: null }));
  });

  it("is not offered a New App beside the Apps they have", async () => {
    vi.mocked(api.listApps).mockResolvedValue({
      apps: [{ id: "app_0123456789abcdef01234567", name: "Shop", created_at: organization.created_at }],
    } as never);
    render(await AppsPage());
    expect(screen.getByTestId("app-row")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "New App" })).toBeNull();
  });
});

describe("a Member on the pages of others", () => {
  it("reads on a host's page that it takes an admin grant on its App", async () => {
    const page = await TargetPage({
      params: Promise.resolve({ targetId: "tgt_0123456789abcdef01234567" }),
      searchParams: Promise.resolve({}),
    });
    render(page);
    expect(screen.getByTestId("target-closed").textContent).toBe(
      "You can see this host in the list. Opening it takes Admin access to its App.",
    );
    as("viewer");
    await expect(
      TargetPage({
        params: Promise.resolve({ targetId: "tgt_0123456789abcdef01234567" }),
        searchParams: Promise.resolve({}),
      }),
    ).rejects.toThrow("403");
  });

  it("finds no control on Data controls, only who can use them", async () => {
    render(await DataControlsPage({ searchParams: Promise.resolve({ step: "delete" }) }));
    expect(screen.getByTestId("data-owner-only").textContent).toBe(
      "Only an Owner or an Admin of this Organization uses these controls. Ask one of them.",
    );
    expect(screen.queryByTestId("data-export")).toBeNull();
    expect(document.querySelector("main form")).toBeNull();
    expect(screen.queryByTestId("nav-members")).toBeNull();
    expect(api.getRetention).not.toHaveBeenCalled();
  });
});
