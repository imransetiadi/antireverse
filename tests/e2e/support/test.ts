// Slice 42: the `test` of the browser journeys. Beside what a journey proves, every distinct state of a Console page
// that it reaches is checked for accessibility (support/accessibility.ts): just before each action, which is what the
// person saw when they acted, and at the end. A defect fails the journey that saw it, after its own steps, with the
// page and the element.
//
// Playwright has no hook for "before each action", so the methods of its Locator, Page and BrowserContext are wrapped
// once for each worker. A journey calls them as ever.
import { type BrowserContext, test as base, type Locator, type Page } from "@playwright/test";
import { CONSOLE_URL } from "../playwright.config.ts";
import { controlsOf, defectsOf, shownInstead } from "./accessibility.ts";
import { consoleRoutes, routeOf, SCANNED } from "./routes.ts";

export { expect } from "@playwright/test";

/** The Console's origins: a passkey needs a domain, so one journey opens the same server as `localhost`. */
const ORIGINS: readonly string[] = [CONSOLE_URL, CONSOLE_URL.replace("127.0.0.1", "localhost")];
/** What a person does to a page. `fill` is not here: it changes a value, and what follows it is one of these. */
const LOCATOR_ACTIONS = [
  "click",
  "dblclick",
  "check",
  "uncheck",
  "setChecked",
  "selectOption",
  "press",
  "tap",
] as const;
const PAGE_ACTIONS = ["goto", "reload", "goBack", "goForward", "close"] as const;
/** An action waits for its element by itself; the scan waits no longer than this for it, or for a title, to appear. */
const APPEAR_MS = 5_000;

const routes = consoleRoutes();
/** The states this worker has scanned: a state seen again is not scanned again. */
const states = new Set<string>();
/** The routes this worker has walked through with the Tab key, each with the kinds of controls it had. */
const walked = new Set<string>();
/** Contexts without client-side script: axe cannot run there. */
const unscanned = new WeakSet<BrowserContext>();

/** What the journey under way has seen; null between journeys. */
let journey: { defects: Map<string, string>; scanned: Set<string> } | null = null;

/** Leaves the pages of a context with JavaScript off out of the scan. Their states are seen with it on. */
export function withoutScan(context: BrowserContext): BrowserContext {
  unscanned.add(context);
  return context;
}

/** The defects that `steps` meet and the routes they open, taken out of the journey: for the test of this very scan. */
export async function scanned(steps: () => Promise<void>): Promise<{ defects: string[]; routes: string[] }> {
  const kept = journey;
  journey = { defects: new Map(), scanned: new Set() };
  await steps();
  const found = { defects: [...journey.defects.values()], routes: [...journey.scanned] };
  journey = kept;
  return found;
}

/**
 * Ids and times differ in every run; what is on the page and how it is built does not. A number in a class or a style is
 * a size, and a long one is a name.
 */
function withoutNumbers(html: string): string {
  return html.replace(/ (?:class|style)="[^"]*"|[0-9a-f]{12,}|\d+/g, (found) =>
    found.startsWith(" ") || /^\d{9,}$/.test(found) ? found : "",
  );
}

const bodyOf = async (page: Page): Promise<string> =>
  withoutNumbers(await page.evaluate(() => document.body.outerHTML));

/** `mayChange`: a page that changes by itself while it is looked at is looked at as it is. */
async function scan(page: Page, mayChange = false): Promise<void> {
  if (journey === null || page.isClosed() || unscanned.has(page.context())) return;
  const url = new URL(page.url());
  if (!ORIGINS.includes(url.origin)) return;
  // Next.js takes the title of the last page away before it gives the next one its own. One that stays away is a defect.
  await page.waitForFunction(() => document.title !== "", undefined, { timeout: APPEAR_MS }).catch(() => undefined);
  // The address of an Incident that shows "Page not found" is not the page of an Incident.
  const route = (await shownInstead(page)) ?? routeOf(url.pathname, routes) ?? "not found";
  const title = await page.title();
  const body = await bodyOf(page);
  const state = `${route} ${title} ${body}`;
  if (states.has(state)) return;
  // The walk with the Tab key takes longer: once for each set of controls that a route shows.
  const controls = `${route} ${await controlsOf(page)}`;
  const defects = await defectsOf(page, { keyboard: !walked.has(controls) });
  // A link of the Console changes the page without loading one: half of what was read is of the page that was left.
  if ((await page.title()) !== title || page.url() !== url.href) throw new Error("navigation without a load");
  // A page may ask for itself again, as that of a Build does while an Assessment runs: a control that went away in the
  // middle of the walk with the Tab key is not one that the key passes by. Without a defect there is nothing to doubt.
  if (defects.length > 0 && !mayChange && (await bodyOf(page)) !== body) throw new Error("navigation within the page");
  // Only now: a page that moved on in the middle is looked at again.
  states.add(state);
  walked.add(controls);
  journey?.scanned.add(route);
  for (const defect of defects) {
    // One line for each defect of a route, however many states show it.
    journey?.defects.set(`${route} ${defect.split("\n")[0]}`, `${url.pathname}: ${defect}`);
  }
}

/** A page that moves on or changes by itself while it is scanned is scanned where it arrives. */
async function scanSettled(page: Page): Promise<void> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      await scan(page, attempt === 3);
      return;
    } catch (error) {
      if (page.isClosed()) return;
      if (attempt === 3 || !/Execution context was destroyed|navigation/i.test(String(error))) throw error;
      await page.waitForLoadState();
    }
  }
}

type Method = (this: unknown, ...parameters: unknown[]) => Promise<unknown>;

function before(prototype: object, names: readonly string[], look: (target: never) => Promise<void>): void {
  const methods = prototype as Record<string, Method>;
  for (const name of names) {
    const real = methods[name] as Method;
    methods[name] = async function (...parameters) {
      await look(this as never);
      return real.apply(this, parameters);
    };
  }
}

let wrapped = false;
function wrap(page: Page): void {
  if (wrapped) return;
  wrapped = true;
  before(Object.getPrototypeOf(page.locator("body")), LOCATOR_ACTIONS, async (target: Locator) => {
    // Without the element the action itself fails, with a better message.
    await target.waitFor({ timeout: APPEAR_MS }).catch(() => undefined);
    await scanSettled(target.page());
  });
  before(Object.getPrototypeOf(page), PAGE_ACTIONS, scanSettled);
  before(Object.getPrototypeOf(page.context()), ["close"], async (context: BrowserContext) => {
    for (const each of context.pages()) await scanSettled(each);
  });
}

export const test = base.extend<{ accessibility: undefined }>({
  accessibility: [
    async ({ page }, use, info) => {
      wrap(page);
      journey = { defects: new Map(), scanned: new Set() };
      await use(undefined);
      // A journey that failed says why by itself; the state it stopped in is nobody's.
      if (info.status === info.expectedStatus) {
        const contexts = page.context().browser()?.contexts() ?? [page.context()];
        for (const context of contexts) for (const each of context.pages()) await scanSettled(each);
      }
      const { defects, scanned } = journey;
      journey = null;
      for (const route of scanned) info.annotations.push({ type: SCANNED, description: route });
      if (defects.size > 0) throw new Error(`Accessibility (UIUX.md §12):\n${[...defects.values()].join("\n")}`);
    },
    { auto: true },
  ],
});
