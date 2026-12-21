import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { VitalsBeacon } from "@/features/vitals/beacon.tsx";

// Slice 28e: the browser script reports once, when the page is hidden, and only the three numbers.

type Handler = (list: { getEntries: () => PerformanceEntry[] }) => void;
const handlers = new Map<string, Handler>();
const beacon = vi.fn<(url: string, data: Blob) => boolean>(() => true);

class FakeObserver {
  constructor(private readonly handle: Handler) {}
  observe(options: { type: string }) {
    handlers.set(options.type, this.handle);
  }
  disconnect() {}
}

const feed = (type: string, entries: Partial<PerformanceEntry & { value: number; hadRecentInput: boolean }>[]) =>
  handlers.get(type)?.({ getEntries: () => entries as PerformanceEntry[] });
const hide = () => {
  Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
  document.dispatchEvent(new Event("visibilitychange"));
};

beforeEach(() => {
  handlers.clear();
  beacon.mockClear();
  vi.stubGlobal("PerformanceObserver", FakeObserver);
  Object.defineProperty(navigator, "sendBeacon", { value: beacon, configurable: true });
  Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("VitalsBeacon", () => {
  it("sends the last LCP, the slowest interaction and the shift score once, when the page is hidden", async () => {
    render(<VitalsBeacon enabled />);
    feed("largest-contentful-paint", [{ startTime: 400.4 }, { startTime: 812.6 }]);
    feed("event", [{ duration: 24 }, { duration: 96 }, { duration: 40 }]);
    feed("layout-shift", [
      { value: 0.02, hadRecentInput: false },
      { value: 0.5, hadRecentInput: true },
      { value: 0.01, hadRecentInput: false },
    ]);
    expect(beacon).not.toHaveBeenCalled();
    hide();
    hide();
    expect(beacon).toHaveBeenCalledTimes(1);
    const [url, blob] = beacon.mock.calls[0] ?? [];
    expect(url).toBe("/api/vitals");
    expect(JSON.parse(await (blob as Blob).text())).toEqual({ lcp_ms: 813, inp_ms: 96, cls: 0.03 });
  });

  it("sends nothing when disabled, or when the browser measured nothing", () => {
    render(<VitalsBeacon enabled={false} />);
    hide();
    cleanup();
    render(<VitalsBeacon enabled />);
    hide();
    expect(beacon).not.toHaveBeenCalled();
  });
});
