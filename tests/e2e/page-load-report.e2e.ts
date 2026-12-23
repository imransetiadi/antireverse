/// <reference lib="dom" />
// Slice 28g: what the Console's page-load script sends, in a real browser. The unit tests stand in for the library
// that measures; here the browser measures. A tab opened in the background and a page whose small layout shifts lie
// far apart were both reported as bad page loads before (independent review of slice 28e).
import type { Page } from "@playwright/test";
import { expect, test } from "./support/test.ts";

interface Seen {
  reports: { lcp_ms?: number; inp_ms?: number; cls?: number }[];
  shifts: number[];
}

/** Keeps what is sent and every layout shift without input in this tab's session storage, which outlives the page. */
async function watch(page: Page, options: { background?: boolean } = {}): Promise<void> {
  await page.addInitScript(({ background }) => {
    if (location.pathname !== "/sign-in") return;
    const keep = (key: string, value: unknown) =>
      sessionStorage.setItem(key, JSON.stringify([...JSON.parse(sessionStorage.getItem(key) ?? "[]"), value]));
    const send = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = (url, data) => {
      if (String(url).endsWith("/api/vitals")) keep("reports", JSON.parse(String(data)));
      return send(url, data);
    };
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries() as (PerformanceEntry & { value: number; hadRecentInput: boolean })[])
        if (!entry.hadRecentInput) keep("shifts", entry.value);
    }).observe({ type: "layout-shift", buffered: true });
    if (background) {
      let hidden = true;
      const real = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState");
      Object.defineProperty(document, "visibilityState", {
        configurable: true,
        get: () => (hidden ? "hidden" : real?.get?.call(document)),
      });
      addEventListener("e2e:look", (event) => {
        hidden = !(event as CustomEvent<boolean>).detail;
        document.dispatchEvent(new Event("visibilitychange"));
      });
    }
  }, options);
}

/** Leaves the page, as a reader does, and reads back what it sent. */
async function leave(page: Page): Promise<Seen> {
  await page.goto("/healthz");
  return page.evaluate(() => ({
    reports: JSON.parse(sessionStorage.getItem("reports") ?? "[]"),
    shifts: JSON.parse(sessionStorage.getItem("shifts") ?? "[]"),
  }));
}

test("a page load is reported once, with its paint time and its largest window of layout shifts", async ({ page }) => {
  await watch(page);
  await page.goto("/sign-in", { waitUntil: "networkidle" });
  // Three pushes of the page, over a second apart: three windows, none of them bad by itself.
  for (let i = 0; i < 3; i++) {
    await page.evaluate(() => {
      const block = document.createElement("div");
      block.style.height = "60px";
      document.body.prepend(block);
    });
    await page.waitForTimeout(1_300);
  }
  const { reports, shifts } = await leave(page);
  expect(reports).toHaveLength(1);
  expect(reports[0]?.lcp_ms).toBeGreaterThan(0);
  const all = shifts.reduce((sum, value) => sum + value, 0);
  expect(shifts.length).toBeGreaterThanOrEqual(3);
  expect(reports[0]?.cls).toBeGreaterThan(0);
  expect(reports[0]?.cls).toBeLessThan(all * 0.75);
});

test("a page opened in the background, glanced at and used later reports its interaction and no paint time", async ({
  page,
}) => {
  await watch(page, { background: true });
  await page.goto("/sign-in", { waitUntil: "networkidle" });
  const look = (at: boolean) => page.evaluate((on) => dispatchEvent(new CustomEvent("e2e:look", { detail: on })), at);
  await look(true);
  await page.waitForTimeout(300);
  // Away again with nothing measured: the report is not spent.
  await look(false);
  await look(true);
  await page.evaluate(() => {
    const button = document.createElement("button");
    button.id = "slow";
    button.textContent = "slow";
    button.style.cssText = "position:fixed;inset:0 auto auto 0;z-index:9999";
    button.addEventListener("click", () => {
      const end = performance.now() + 300;
      while (performance.now() < end);
    });
    document.body.append(button);
  });
  await page.click("#slow");
  await page.waitForTimeout(1_500);
  const { reports } = await leave(page);
  expect(reports).toEqual([{ inp_ms: expect.any(Number) }]);
  expect(reports[0]?.inp_ms).toBeGreaterThan(250);
});
