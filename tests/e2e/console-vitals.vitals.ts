/// <reference lib="dom" />
// PB-19 in a lab: Largest Contentful Paint, Cumulative Layout Shift and interaction latency of the Console's key
// routes, in Chromium against the production build, each route loaded several times and judged at the 75th percentile
// as PB-19 is (LCP ≤ 2.0 s, INP ≤ 200 ms, CLS ≤ 0.1).
//
// What this is not: SLO-08 ("successful page loads meeting PB-19", 99.9 %) counts the loads of real users on real
// devices, which a lab cannot. This is the regression gate of PERFORMANCE.md §15; SLO-08 stays "not measured" until the
// Console reports field data. Interaction latency is the longest Event Timing duration of the interactions made here (a
// click on the page, a key press, typing in the sign-in field); it stands in for INP and is not the same figure.
import { expect, type Page, test } from "@playwright/test";
import { newAddress, signIn } from "./support/sign-in.ts";

/** PB-19 (PERFORMANCE.md §3). */
const BUDGET = { lcpMs: 2000, inpMs: 200, cls: 0.1 } as const;
/** Loads per route; the 75th percentile of five is the fourth best. */
const LOADS = 5;

interface Sample {
  lcp: number;
  cls: number;
  inp: number;
}

/** Registers the observers before the page's own scripts run. */
async function observe(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const w = window as unknown as { __v: { lcp: number; cls: number; inp: number } };
    w.__v = { lcp: 0, cls: 0, inp: 0 };
    const watch = (
      type: PerformanceEntry["entryType"],
      handle: (entry: PerformanceEntry) => void,
      extra: object = {},
    ) => {
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) handle(entry);
        }).observe({ type, buffered: true, ...extra });
      } catch {
        // A type this browser does not know stays at 0.
      }
    };
    watch("largest-contentful-paint", (entry) => {
      w.__v.lcp = entry.startTime;
    });
    watch("layout-shift", (entry) => {
      const shift = entry as PerformanceEntry & { value: number; hadRecentInput: boolean };
      if (!shift.hadRecentInput) w.__v.cls += shift.value;
    });
    watch(
      "event",
      (entry) => {
        w.__v.inp = Math.max(w.__v.inp, entry.duration);
      },
      { durationThreshold: 16 },
    );
  });
}

async function measure(page: Page, path: string): Promise<Sample> {
  await page.goto(path, { waitUntil: "load" });
  await page.waitForLoadState("networkidle");
  // Interactions: a click on the page's heading, a key press, and typing where there is a field.
  await page.locator("h1, h2, main").first().click();
  await page.keyboard.press("Tab");
  const email = page.getByLabel("Email address");
  if ((await email.count()) > 0) await email.fill("vitals@example.com");
  // Let the browser report the last layout shift and the event entries.
  await page.waitForTimeout(1000);
  return page.evaluate(() => (window as unknown as { __v: Sample }).__v);
}

/** The 75th percentile (nearest rank). */
const p75 = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.ceil(values.length * 0.75) - 1] ?? 0;

test("the Console's key routes meet PB-19 in a lab", async ({ page }) => {
  const results: { route: string; lcp: number; inp: number; cls: number }[] = [];
  await observe(page);

  const record = async (route: string) => {
    const samples: Sample[] = [];
    for (let i = 0; i < LOADS; i += 1) samples.push(await measure(page, route));
    results.push({
      route,
      lcp: p75(samples.map((s) => s.lcp)),
      inp: p75(samples.map((s) => s.inp)),
      cls: p75(samples.map((s) => s.cls)),
    });
  };

  await record("/sign-in");

  // Signed in, with an Organization: the pages a customer lives in.
  await signIn(page, newAddress("vitals"));
  await page.getByLabel("Organization name").fill("Vitals");
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.getByRole("link", { name: "Continue" }).click();
  for (const route of ["/apps", "/incidents", "/prove/campaigns", "/settings/allowlist"]) await record(route);

  console.log(
    `PB-19 lab, p75 of ${LOADS} loads (budget LCP ${BUDGET.lcpMs} ms, interaction ${BUDGET.inpMs} ms, CLS ${BUDGET.cls}):\n${results
      .map(
        (r) =>
          `  ${r.route.padEnd(22)} LCP ${r.lcp.toFixed(0)} ms  interaction ${r.inp.toFixed(0)} ms  CLS ${r.cls.toFixed(3)}`,
      )
      .join("\n")}`,
  );
  for (const r of results) {
    expect(r.lcp, `${r.route} LCP`).toBeGreaterThan(0);
    expect(r.lcp, `${r.route} LCP`).toBeLessThanOrEqual(BUDGET.lcpMs);
    expect(r.inp, `${r.route} interaction`).toBeLessThanOrEqual(BUDGET.inpMs);
    expect(r.cls, `${r.route} CLS`).toBeLessThanOrEqual(BUDGET.cls);
  }
});
