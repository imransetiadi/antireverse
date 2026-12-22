import {
  type Detection,
  EXAMPLE_DETECTION,
  EXAMPLE_INCIDENT,
  EXAMPLE_STORED_EVENT,
  type Incident,
  IncidentDetailResponseSchema,
} from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// Slice 33b: a "Distributed credential stuffing" Incident is about a sign-in route. The Incident page and the list name
// the route; no network can be blocked from it, and the page says what helps instead.

vi.mock("@/app/actions.ts", () => ({
  updateIncidentAction: vi.fn(),
  createContainmentAction: vi.fn(),
  liftContainmentAction: vi.fn(),
  signOutAction: vi.fn(),
}));

import { IncidentDetail } from "@/features/incidents/incident-detail.tsx";
import { IncidentList } from "@/features/incidents/incident-list.tsx";
import { makeWaveIncident } from "../scripts/stub-wave.mjs";

const ROUTE = "POST /api/login";
const wave: Incident = {
  ...EXAMPLE_INCIDENT,
  rule: "distributed-stuffing",
  title: "Distributed credential stuffing",
  ip_prefix: null,
  route: ROUTE,
};
const detection: Detection = {
  ...EXAMPLE_DETECTION,
  rule: "distributed-stuffing",
  ip_prefix: null,
  route: ROUTE,
  count: 132,
  networks: 104,
  window_start: "2026-11-10T11:00:00.000Z",
  window_end: "2026-11-10T11:03:20.000Z",
};

function show(more: Partial<Incident> = {}, confirmResolve = false, evidence = [EXAMPLE_STORED_EVENT]) {
  render(
    <IncidentDetail
      incident={{ ...wave, ...more }}
      detections={[detection]}
      evidence={evidence}
      appName="shop-web"
      confirmResolve={confirmResolve}
      actors={[{ ip_hash: "iph_2932b22cf89905dbc929c64247ddad3e", events: 1 }]}
      containments={[]}
      now={Date.UTC(2026, 10, 10, 12)}
      block={{ kind: "prefix", ttl: 3600 }}
    />,
  );
}

describe("IncidentDetail: a Distributed credential stuffing Incident", () => {
  it("names the sign-in route among the facts, and no network", () => {
    show();
    const facts = screen.getByTestId("incident-facts");
    expect(
      within(facts)
        .getAllByRole("term")
        .map((term) => term.textContent),
    ).toEqual(["App", "Environment", "Login route", "Detection rule", "First seen", "Last seen", "Detections"]);
    const route = within(facts).getByTestId("fact-route");
    expect(route.textContent).toBe(ROUTE);
    expect(route.className).toMatch(/\bcode-[1-3]\b/);
    expect(route.className).toContain("break-all");
  });

  it("says why no network can be blocked and what helps, with the way to the App's Policy", () => {
    show();
    expect(screen.queryByTestId("containment-bar")).toBeNull();
    expect(screen.queryByTestId("containment-confirm")).toBeNull();
    const note = screen.getByTestId("containment-wave-note");
    expect(note.textContent).toBe(
      `Blocking networks one by one does little against this attack: it comes from many at once. A Rule on ${ROUTE} that requires a signed request refuses scripts without Guard, and a second factor protects accounts whose password is known. Check the accounts that logged in during this time. Open the Policy`,
    );
    expect(within(note).getByRole("link", { name: "Open the Policy" }).getAttribute("href")).toBe(
      `/apps/${wave.app_id}/policy?environment=${wave.environment}`,
    );
    expect(screen.queryByRole("heading", { name: "Actors" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Blocks" })).toBeNull();
  });

  it("says in the timeline how many sign-ins were refused and from how many networks", () => {
    show();
    expect(screen.getByTestId("detection-item").textContent).toContain(
      "132 refused logins from 104 networks between 11:00:00 and 11:03:20 UTC",
    );
  });

  it("shows the refused sign-ins as evidence", () => {
    show();
    const evidence = screen.getByTestId("incident-evidence");
    expect(evidence.textContent).toContain(
      "Up to 20 refused logins on this route in the Incident's time span, newest first, as stored.",
    );
    expect(within(evidence).getByRole("table").querySelector("caption")?.textContent).toBe(
      `Refused logins on ${ROUTE} in shop-web, newest first`,
    );
  });

  it("says so when none is stored any more", () => {
    show({}, false, []);
    expect(screen.getByTestId("evidence-empty").textContent).toContain(
      "No stored refused logins on this route in the Incident's time span.",
    );
  });

  it("names the route when it asks to resolve, and once it is resolved", () => {
    show({}, true);
    expect(screen.getByTestId("incident-confirm").textContent).toContain(
      `Resolve Distributed credential stuffing on shop-web (${wave.environment})? A later wave on ${ROUTE} will open a new Incident.`,
    );
  });

  it("says a later wave opens a new one once resolved", () => {
    show({ status: "resolved" });
    expect(screen.getByTestId("incident-resolved-note").textContent).toBe(
      "This Incident is resolved. A later wave on the same route opens a new one.",
    );
  });
});

describe("IncidentList: a Distributed credential stuffing Incident", () => {
  it("names the route under the title, as plain monospace text", () => {
    render(
      <IncidentList
        incidents={[wave, EXAMPLE_INCIDENT]}
        appNames={new Map([[wave.app_id, "shop-web"]])}
        status={undefined}
      />,
    );
    const [first, second] = screen.getAllByTestId("incident-row") as [HTMLElement, HTMLElement];
    const route = within(first).getByTestId("incident-route");
    expect(route.textContent).toBe(ROUTE);
    expect(route.querySelector("a")).toBeNull();
    expect(within(second).queryByTestId("incident-route")).toBeNull();
  });
});

describe("stub: a Distributed credential stuffing Incident", () => {
  it("is a valid Incident detail with refused sign-ins of the route as evidence", () => {
    let n = 0;
    const entry = makeWaveIncident(
      "org_0123456789abcdef01234567",
      { id: wave.app_id, environment: "development" },
      {
        route: ROUTE,
        status: "open",
        bursts: 2,
        endMs: Date.parse("2026-11-14T10:00:00.000Z"),
        gapMs: 60_000,
        newId: (prefix: string) => `${prefix}_${String(++n).padStart(24, "0")}`,
        uuid: () => `01a1df14-21e8-7e77-ad96-${String(++n).padStart(12, "0")}`,
      },
    );
    const parsed = IncidentDetailResponseSchema.parse({ ...entry, containments: [] });
    expect(parsed.incident).toMatchObject({ rule: "distributed-stuffing", route: ROUTE, ip_prefix: null });
    expect(parsed.detections).toHaveLength(2);
    for (const { networks, count } of parsed.detections) expect(count).toBeGreaterThanOrEqual(networks ?? 1_000);
    expect(parsed.evidence).toHaveLength(20);
    for (const { request } of parsed.evidence) expect(`${request.method} ${request.route}`).toBe(ROUTE);
    expect(new Set(parsed.evidence.map(({ actor }) => actor.ip_prefix)).size).toBe(20);
  });
});
