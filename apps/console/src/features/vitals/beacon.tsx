"use client";

import { useEffect } from "react";

// Slice 28e: reports one page load's Core Web Vitals (SLO-08, PB-19) when the page is hidden or left: the largest
// contentful paint, the slowest interaction (Event Timing, standing in for INP) and the layout shift score without
// shifts that follow input. Three numbers, no address, no person. Sent once per page load with `sendBeacon`, to the
// Console's own collector. Where a browser does not know a metric, that number is left out.

interface LayoutShiftEntry extends PerformanceEntry {
  value: number;
  hadRecentInput: boolean;
}

export function VitalsBeacon({ enabled }: { enabled: boolean }) {
  useEffect(() => {
    if (!enabled || typeof PerformanceObserver === "undefined") return;
    let lcp: number | undefined;
    let inp: number | undefined;
    let cls: number | undefined;
    let sent = false;
    const observers: PerformanceObserver[] = [];
    const observe = (type: string, handle: (entries: PerformanceEntryList) => void, extra: object = {}) => {
      try {
        const observer = new PerformanceObserver((list) => handle(list.getEntries()));
        observer.observe({ type, buffered: true, ...extra } as PerformanceObserverInit);
        observers.push(observer);
      } catch {
        // The browser does not support this entry type.
      }
    };
    observe("largest-contentful-paint", (entries) => {
      const last = entries.at(-1);
      if (last) lcp = Math.round(last.startTime);
    });
    observe("layout-shift", (entries) => {
      for (const entry of entries as LayoutShiftEntry[]) {
        if (!entry.hadRecentInput) cls = (cls ?? 0) + entry.value;
      }
    });
    observe(
      "event",
      (entries) => {
        for (const entry of entries) inp = Math.max(inp ?? 0, Math.round(entry.duration));
      },
      { durationThreshold: 16 },
    );
    const send = () => {
      if (sent || document.visibilityState !== "hidden") return;
      sent = true;
      const report: { lcp_ms?: number; inp_ms?: number; cls?: number } = {};
      if (lcp !== undefined) report.lcp_ms = Math.min(lcp, 600_000);
      if (inp !== undefined) report.inp_ms = Math.min(inp, 60_000);
      if (cls !== undefined) report.cls = Math.min(Math.round(cls * 10_000) / 10_000, 10);
      if (Object.keys(report).length === 0) return;
      navigator.sendBeacon("/api/vitals", new Blob([JSON.stringify(report)], { type: "text/plain" }));
    };
    document.addEventListener("visibilitychange", send);
    return () => {
      document.removeEventListener("visibilitychange", send);
      for (const observer of observers) observer.disconnect();
    };
  }, [enabled]);
  return null;
}
