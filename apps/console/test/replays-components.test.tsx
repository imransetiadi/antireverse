import {
  type Detection,
  EXAMPLE_DETECTION,
  EXAMPLE_INCIDENT,
  EXAMPLE_STORED_EVENT,
  type Incident,
} from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// Slice 41: a "Replayed request" Incident is about the route to which copies of signed requests were sent. Whoever sent
// them can be blocked, and the page says what refuses every copy, and what copies from many networks mean.

vi.mock("@/app/actions.ts", () => ({
  updateIncidentAction: vi.fn(),
  createContainmentAction: vi.fn(),
  liftContainmentAction: vi.fn(),
  signOutAction: vi.fn(),
}));

import { SignatureChip } from "@/components/signature-chip.tsx";
import { IncidentDetail } from "@/features/incidents/incident-detail.tsx";

const ROUTE = "POST /api/orders";
const incident: Incident = {
  ...EXAMPLE_INCIDENT,
  rule: "replayed-request",
  title: "Replayed request",
  ip_prefix: null,
  route: ROUTE,
};
const detection: Detection = {
  ...EXAMPLE_DETECTION,
  rule: "replayed-request",
  ip_prefix: "203.0.113.0/24",
  route: ROUTE,
  count: 12,
  window_start: "2026-11-10T11:00:00.000Z",
  window_end: "2026-11-10T11:03:20.000Z",
};
const copied = {
  ...EXAMPLE_STORED_EVENT,
  signature: { status: "replayed" as const, body: "checked" as const, copy: 3, others_answered: 2 },
};

function show(over: Partial<Parameters<typeof IncidentDetail>[0]> = {}) {
  render(
    <IncidentDetail
      incident={incident}
      detections={[detection]}
      evidence={[copied]}
      appName="shop-web"
      confirmResolve={false}
      actors={[{ ip_hash: "iph_2932b22cf89905dbc929c64247ddad3e", events: 12 }]}
      containments={[]}
      now={Date.UTC(2026, 10, 10, 12)}
      {...over}
    />,
  );
}

describe("IncidentDetail: Replayed request", () => {
  it("names the route, and lets an Actor be blocked but no network", () => {
    show();
    const facts = within(screen.getByTestId("incident-facts"));
    expect(facts.getAllByRole("term").map((term) => term.textContent)).toContain("Route");
    expect(facts.getByTestId("fact-route").textContent).toBe(ROUTE);
    expect(screen.getByTestId("containment-block-actor")).toBeTruthy();
    expect(screen.queryByTestId("containment-block-network")).toBeNull();
    expect(screen.queryByTestId("containment-wave-note")).toBeNull();
    expect(screen.getByRole("heading", { name: "Actors" })).toBeTruthy();
  });

  it("says what refuses every copy, and what copies from many networks mean", () => {
    show();
    const note = screen.getByTestId("incident-replays-note");
    expect(note.textContent).toBe(
      `The same signed request came again after it was answered, or at least ten times. A browser does that by itself only if the answers got lost on the way. Where a Rule on ${ROUTE} requires a signed request in Enforce mode, Shield refuses every copy; otherwise the app carried them out: check what it did twice. If the copies come from many of your visitors, your own code may keep the headers of Guard and send them again: sign each request anew. Open the Policy`,
    );
    expect(within(note).getByRole("link", { name: "Open the Policy" }).getAttribute("href")).toBe(
      `/apps/${incident.app_id}/policy?environment=${incident.environment}`,
    );
  });

  it("says in the timeline how many copies came, and from which network", () => {
    show();
    expect(screen.getByTestId("detection-window").textContent).toBe(
      "12 copies from 203.0.113.0/24 between 11:00:00 and 11:03:20 UTC",
    );
  });

  it("says so when a Detection stands for all other networks, or the address is not known", () => {
    show({ detections: [{ ...detection, ip_prefix: null, count: 1 }] });
    expect(screen.getByTestId("detection-window").textContent).toBe(
      "1 copy from other or unknown networks between 11:00:00 and 11:03:20 UTC",
    );
  });

  it("shows the copies as evidence, or says that none is stored any more", () => {
    show();
    const evidence = screen.getByTestId("incident-evidence");
    expect(evidence.textContent).toContain(
      "Up to 20 copies of signed requests on this route in the Incident's time span, newest first, as stored.",
    );
    expect(within(evidence).getByRole("table").querySelector("caption")?.textContent).toBe(
      `Copies of signed requests on ${ROUTE} in shop-web, newest first`,
    );
  });

  it("says when none is stored any more", () => {
    show({ evidence: [] });
    expect(screen.getByTestId("evidence-empty").textContent).toContain(
      "No stored copies on this route in the Incident's time span.",
    );
  });

  it("asks before it is resolved, and says what opens a new one", () => {
    show({ confirmResolve: true });
    expect(document.body.textContent).toContain(
      `Resolve Replayed request on shop-web (${incident.environment})? Later copies on ${ROUTE} will open a new Incident.`,
    );
  });

  it("says after it was resolved what opens a new one", () => {
    show({ incident: { ...incident, status: "resolved" } });
    expect(screen.getByTestId("incident-resolved-note").textContent).toBe(
      "This Incident is resolved. Later copies on the same route open a new one.",
    );
  });
});

describe("SignatureChip: a replayed request", () => {
  const titleOf = (signature: Parameters<typeof SignatureChip>[0]["signature"]) => {
    render(<SignatureChip signature={signature} />);
    return screen.getByTestId("signature-chip").getAttribute("title");
  };

  it("says which request with this signature it was, and how many others were answered", () => {
    expect(titleOf(copied.signature)).toBe(
      "This Shield saw the same signed request before. It is number 3 with this signature, and 2 others were answered.",
    );
  });

  it("says that a browser may have sent it again when no other was answered", () => {
    expect(titleOf({ ...copied.signature, copy: 2, others_answered: 0 })).toBe(
      "This Shield saw the same signed request before. It is number 2 with this signature, and no other was answered for good: a browser sends a request again when the connection breaks or the app asks for it.",
    );
  });

  it("says what it said before for an older Shield", () => {
    expect(titleOf({ status: "replayed", body: "none" })).toBe(
      "This Shield saw the same signed request within the last 120 seconds.",
    );
  });
});
