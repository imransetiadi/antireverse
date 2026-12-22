import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { VitalsBeacon } from "@/features/vitals/beacon.tsx";

// Slice 28e: the browser script reports once, when the page is hidden, and only the three numbers. Slice 28g: the
// numbers come from the `web-vitals` library that Next.js carries, which stands in here; a real browser measures in
// tests/e2e/page-load-report.e2e.ts.

type Note = (metric: { name: string; value: number; navigationType: string }) => void;
const library = vi.hoisted(() => ({ note: null as Note | null, uses: 0 }));
vi.mock("next/web-vitals", () => ({
  useReportWebVitals: (note: Note) => {
    library.note = note;
    library.uses++;
  },
}));

const beacon = vi.fn<(url: string, data: string) => boolean>(() => true);
const measure = (name: string, value: number, navigationType = "navigate") =>
  library.note?.({ name, value, navigationType });
const show = (state: "visible" | "hidden") => {
  Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
  document.dispatchEvent(new Event("visibilitychange"));
};
const sent = () => beacon.mock.calls.map(([url, data]) => [url, JSON.parse(data)]);

beforeEach(() => {
  library.note = null;
  library.uses = 0;
  beacon.mockClear();
  Object.defineProperty(navigator, "sendBeacon", { value: beacon, configurable: true });
  Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true });
});
afterEach(cleanup);

describe("VitalsBeacon", () => {
  it("sends the last value of each number once, when the page is hidden", () => {
    render(<VitalsBeacon enabled />);
    measure("TTFB", 80);
    measure("FCP", 300);
    measure("LCP", 400.4);
    measure("LCP", 812.6);
    measure("INP", 96);
    measure("CLS", 0.012345);
    expect(beacon).not.toHaveBeenCalled();
    show("hidden");
    show("visible");
    show("hidden");
    expect(sent()).toEqual([["/api/vitals", { lcp_ms: 813, inp_ms: 96, cls: 0.0123 }]]);
  });

  it("keeps the one report for when there is something to say: a look away before the first paint does not spend it", () => {
    render(<VitalsBeacon enabled />);
    show("hidden");
    show("visible");
    measure("INP", 408);
    show("hidden");
    expect(sent()).toEqual([["/api/vitals", { inp_ms: 408 }]]);
  });

  it("takes only what the page load itself measured, within the bounds the API accepts", () => {
    render(<VitalsBeacon enabled />);
    measure("LCP", 900);
    measure("LCP", 5_000, "soft-navigation");
    measure("CLS", 0.4, "soft-navigation");
    measure("INP", -1);
    measure("CLS", 99);
    show("hidden");
    expect(sent()).toEqual([["/api/vitals", { lcp_ms: 900, cls: 10 }]]);
  });

  it("hands the library one function for the life of the page: each new one would register its observers again", () => {
    const { rerender } = render(<VitalsBeacon enabled />);
    const first = library.note;
    rerender(<VitalsBeacon enabled />);
    expect(library.uses).toBeGreaterThan(1);
    expect(library.note).toBe(first);
  });

  it("measures nothing when disabled, and sends nothing when there was nothing to measure", () => {
    render(<VitalsBeacon enabled={false} />);
    expect(library.uses).toBe(0);
    show("hidden");
    cleanup();
    render(<VitalsBeacon enabled />);
    show("hidden");
    expect(beacon).not.toHaveBeenCalled();
  });
});
