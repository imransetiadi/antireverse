import {
  type Detection,
  EXAMPLE_DETECTION,
  EXAMPLE_INCIDENT,
  EXAMPLE_STORED_EVENT,
  type Incident,
} from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// Slice 34: an "Enumeration" Incident is about a network, as most are, and each of its Detections names the route that
// was walked. Slice 37: so does a "Scraping" Incident, about the objects that the app gave.

vi.mock("@/app/actions.ts", () => ({
  updateIncidentAction: vi.fn(),
  createContainmentAction: vi.fn(),
  liftContainmentAction: vi.fn(),
  signOutAction: vi.fn(),
}));

import { IncidentDetail } from "@/features/incidents/incident-detail.tsx";

const walk: Incident = { ...EXAMPLE_INCIDENT, rule: "enumeration", title: "Enumeration" };
const detection = (n: number, route: string, count: number): Detection => ({
  ...EXAMPLE_DETECTION,
  id: `dtc_${String(n).padStart(24, "0")}`,
  rule: "enumeration",
  route,
  count,
  window_start: "2026-11-10T11:00:00.000Z",
  window_end: "2026-11-10T11:03:20.000Z",
  detected_at: `2026-11-10T11:0${3 + n}:21.000Z`,
});

function show(incident: Incident, detections: Detection[]) {
  render(
    <IncidentDetail
      incident={incident}
      detections={detections}
      evidence={[EXAMPLE_STORED_EVENT]}
      appName="shop-web"
      confirmResolve={false}
      actors={[{ ip_hash: "iph_2932b22cf89905dbc929c64247ddad3e", events: 130 }]}
      containments={[]}
      now={Date.UTC(2026, 10, 10, 12)}
    />,
  );
}

describe("IncidentDetail: an Enumeration Incident", () => {
  it("says in the timeline which route was walked, and how many objects were refused", () => {
    show(walk, [detection(1, "GET /api/orders/:id", 30), detection(2, "GET /api/invoices/:id", 100)]);
    const items = screen.getAllByTestId("detection-item");
    expect(items[0]?.textContent).toContain(
      "30 different objects refused on GET /api/orders/:id between 11:00:00 and 11:03:20 UTC",
    );
    expect(items[1]?.textContent).toContain("100 different objects refused on GET /api/invoices/:id");
    expect(within(items[0] as HTMLElement).getByTestId("detection-window").className).toContain("break-words");
  });

  it("is about a network: its clients and the network can be blocked", () => {
    show(walk, [detection(1, "GET /api/orders/:id", 30)]);
    expect(screen.getByTestId("fact-network").textContent).toBe("203.0.113.0/24");
    expect(screen.queryByTestId("fact-route")).toBeNull();
    expect(screen.queryByTestId("containment-wave-note")).toBeNull();
    expect(screen.getByRole("heading", { name: "Actors" })).toBeDefined();
    expect(screen.getByTestId("incident-evidence").textContent).toContain("Events from this network");
  });

  it("says what to look at next: what the app gave", () => {
    show(walk, [detection(1, "GET /api/orders/:id", 30)]);
    expect(screen.getByTestId("incident-walk-note").textContent).toBe(
      "The app refused these objects. Check what it gave to the same client on the same route: one of them may belong to somebody else.",
    );
  });

  it("says none of this for another Incident", () => {
    show(EXAMPLE_INCIDENT, [EXAMPLE_DETECTION]);
    expect(screen.queryByTestId("incident-walk-note")).toBeNull();
    expect(screen.queryByTestId("incident-reading-note")).toBeNull();
    expect(screen.getByTestId("detection-item").textContent).toContain("20 matching Events between");
  });
});

describe("IncidentDetail: a Scraping Incident", () => {
  const reading: Incident = { ...EXAMPLE_INCIDENT, rule: "scraping", title: "Scraping" };
  const read = { ...detection(1, "GET /api/products/:id", 1_204), rule: "scraping" } as Detection;

  it("says in the timeline which route was read, and how many objects the client got", () => {
    show(reading, [read]);
    expect(screen.getByTestId("detection-item").textContent).toContain(
      "One client got 1204 different objects on GET /api/products/:id between 11:00:00 and 11:03:20 UTC",
    );
    expect(screen.getByTestId("detection-item").textContent).not.toContain("refused");
  });

  it("is about a network that can be blocked, and says how to allow a reader that is known, and what that means", () => {
    show(reading, [read]);
    expect(screen.getByTestId("fact-network").textContent).toBe("203.0.113.0/24");
    expect(screen.queryByTestId("containment-wave-note")).toBeNull();
    expect(screen.queryByTestId("incident-walk-note")).toBeNull();
    const note = screen.getByTestId("incident-reading-note");
    expect(note.textContent).toBe(
      "The app gave this client far more than others usually get. If you know the reader, such as a partner or a job of your own, add its address to the never block list: then it opens no Scraping Incident, and containment and request limits leave it alone. Open the never block list",
    );
    expect(within(note).getByRole("link").getAttribute("href")).toBe("/settings/allowlist");
  });
});
