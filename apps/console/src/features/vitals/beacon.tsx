"use client";

import { useReportWebVitals } from "next/web-vitals";
import { useEffect, useState } from "react";

// Slice 28e: reports one page load's Core Web Vitals (SLO-08, PB-19) when the page is hidden or left: largest
// contentful paint, interaction to next paint and cumulative layout shift. Three numbers, no address, no person. Sent
// once per page load with `sendBeacon`, to the Console's own collector. Where the browser does not know a metric, or
// there was none, that number is left out: a page opened in the background has no paint time and no layout shift
// score, a page nobody touched has no interaction. A page with none of the three reports nothing.
//
// Slice 28g (D-272): the numbers are those of the `web-vitals` library, which Next.js carries (`next/web-vitals`), so
// that they mean what PB-19 means by them. The observers written here before took the first look at a background tab
// for its paint, and added up layout shifts over the whole life of a page. Known limit: the library takes interactions
// in when the browser is idle, so one that was followed by nothing but work until the page was left is missing.

type Metric = Parameters<Parameters<typeof useReportWebVitals>[0]>[0];
interface Report {
  lcp_ms?: number;
  inp_ms?: number;
  cls?: number;
}

function createCollector() {
  const report: Report = {};
  let sent = false;
  return {
    /** Takes a metric of the page load itself; what a later in-page navigation measures is not a page load. */
    note(metric: Metric): void {
      if ((metric.navigationType as string) === "soft-navigation" || metric.value < 0) return;
      if (metric.name === "LCP") report.lcp_ms = Math.min(Math.round(metric.value), 600_000);
      if (metric.name === "INP") report.inp_ms = Math.min(Math.round(metric.value), 60_000);
      if (metric.name === "CLS") report.cls = Math.min(Math.round(metric.value * 10_000) / 10_000, 10);
    },
    /** The library reports in the window's capture phase, so what it has is here before this listener runs. */
    send(): void {
      if (sent || document.visibilityState !== "hidden" || Object.keys(report).length === 0) return;
      sent = true;
      navigator.sendBeacon("/api/vitals", JSON.stringify(report));
    },
  };
}

function Reporter() {
  const [collector] = useState(createCollector);
  useReportWebVitals(collector.note);
  useEffect(() => {
    document.addEventListener("visibilitychange", collector.send);
    return () => document.removeEventListener("visibilitychange", collector.send);
  }, [collector]);
  return null;
}

export function VitalsBeacon({ enabled }: { enabled: boolean }) {
  return enabled ? <Reporter /> : null;
}
