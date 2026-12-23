import {
  type Detection,
  EXAMPLE_DETECTION,
  EXAMPLE_INCIDENT,
  EXAMPLE_STORED_EVENT,
  type Incident,
} from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// Slice 40: a "Fake accounts" Incident is about one network that made many accounts, which can be blocked, or about the
// sign-up route on which many networks made one each. The page says for each what happened and what to do.

vi.mock("@/app/actions.ts", () => ({
  updateIncidentAction: vi.fn(),
  createContainmentAction: vi.fn(),
  liftContainmentAction: vi.fn(),
  signOutAction: vi.fn(),
}));

import { IncidentDetail } from "@/features/incidents/incident-detail.tsx";

const ROUTE = "POST /api/accounts";
const ofOne: Incident = { ...EXAMPLE_INCIDENT, rule: "fake-accounts", title: "Fake accounts", severity: "medium" };
const ofMany: Incident = { ...ofOne, severity: "high", ip_prefix: null, route: ROUTE };
const detection: Detection = {
  ...EXAMPLE_DETECTION,
  rule: "fake-accounts",
  route: ROUTE,
  count: 212,
  window_start: "2026-11-10T11:00:00.000Z",
  window_end: "2026-11-10T11:03:20.000Z",
};

function show(incident: Incident, evidence = [EXAMPLE_STORED_EVENT]) {
  const { ip_prefix } = incident;
  render(
    <IncidentDetail
      incident={incident}
      detections={[{ ...detection, ip_prefix, networks: ip_prefix === null ? 134 : null }]}
      evidence={evidence}
      appName="shop-web"
      confirmResolve={false}
      actors={[{ ip_hash: "iph_2932b22cf89905dbc929c64247ddad3e", events: 1 }]}
      containments={[]}
      now={Date.UTC(2026, 10, 10, 12)}
    />,
  );
}

describe("IncidentDetail: Fake accounts of one network", () => {
  it("lets the network be blocked, and says what to check and how to allow a network that is known", () => {
    show(ofOne);
    expect(screen.getByTestId("containment-bar")).toBeTruthy();
    expect(screen.getByTestId("fact-network").textContent).toBe(EXAMPLE_INCIDENT.ip_prefix);
    const note = screen.getByTestId("incident-accounts-note");
    expect(note.textContent).toBe(
      "The app made these accounts for one network. Check them before they are used. If you know the network, such as a school, an event or an import of your own, add it to the never block list: then it opens no Fake accounts Incident, and containment and request limits leave it alone. Open the never block list",
    );
    expect(within(note).getByRole("link", { name: "Open the never block list" }).getAttribute("href")).toBe(
      "/settings/allowlist",
    );
  });

  it("says in the timeline how many accounts were made, and on which route", () => {
    show(ofOne);
    expect(screen.getByTestId("detection-window").textContent).toBe(
      `212 accounts made on ${ROUTE} between 11:00:00 and 11:03:20 UTC`,
    );
  });
});

describe("IncidentDetail: Fake accounts of many networks", () => {
  it("names the sign-up route, and says why no network can be blocked and what helps", () => {
    show(ofMany);
    const facts = within(screen.getByTestId("incident-facts"));
    expect(facts.getAllByRole("term").map((term) => term.textContent)).toContain("Route for new accounts");
    expect(facts.getByTestId("fact-route").textContent).toBe(ROUTE);
    expect(screen.queryByTestId("containment-bar")).toBeNull();
    expect(screen.queryByTestId("incident-accounts-note")).toBeNull();
    const note = screen.getByTestId("containment-wave-note");
    expect(note.textContent).toBe(
      `Blocking networks one by one does little: each made an account or two. Check the accounts made during this time before they are used, and ask for a confirmed email address or a challenge before an account is made. A Rule on ${ROUTE} that requires a signed request refuses scripts without Guard. Open the Policy`,
    );
    expect(within(note).getByRole("link", { name: "Open the Policy" }).getAttribute("href")).toBe(
      `/apps/${ofMany.app_id}/policy?environment=${ofMany.environment}`,
    );
  });

  it("says in the timeline how many accounts came from how many networks", () => {
    show(ofMany);
    expect(screen.getByTestId("detection-window").textContent).toBe(
      "212 accounts from 134 networks that asked for nothing else, between 11:00:00 and 11:03:20 UTC",
    );
  });

  it("shows the accounts made on the route as evidence, and says that real ones are among them", () => {
    show(ofMany);
    const evidence = screen.getByTestId("incident-evidence");
    expect(evidence.textContent).toContain(
      "Up to 20 accounts made on this route in the Incident's time span, newest first, as stored. Those of real newcomers are among them.",
    );
    expect(within(evidence).getByRole("table").querySelector("caption")?.textContent).toBe(
      `Accounts made on ${ROUTE} in shop-web, newest first`,
    );
  });

  it("says so when none is stored any more", () => {
    show(ofMany, []);
    expect(screen.getByTestId("evidence-empty").textContent).toContain(
      "No stored accounts made on this route in the Incident's time span.",
    );
  });
});
