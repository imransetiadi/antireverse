// Slice 42: what is checked of every state of a Console page that a journey reaches (UIUX.md §12, WCAG 2.2 AA).
// axe-core reads what a program can read: names, roles, contrast, landmarks, target sizes. The rest is measured here:
// a title of the page's own, a focus ring on every control, and no sideways scroll of the page at 320 px and with text
// at 200 %. What neither sees (does a name make sense, is the order of a page clear) stays a person's to judge.
import type { Page } from "@playwright/test";
import axe, { type CheckResult } from "axe-core";

/** The product name, which ends every title (apps/console/src/lib/messages/en.ts, `meta.title`). */
const PRODUCT = "Airverse Console";
/** The headings that stand in place of a page that was asked for (the Console's not-found.tsx and error.tsx). */
const SHOWN_INSTEAD = ["Page not found", "This page could not be loaded"];
/** What a person operates. */
const CONTROLS = "a[href], button:enabled, input:enabled, select:enabled, textarea:enabled, summary";
/** The narrowest page of WCAG 1.4.10: 1280 px at 400 % zoom. */
const NARROW = { width: 320, height: 640 };
/** A transition (a button that was just enabled again) ends well before this. */
const SETTLE_MS = 1_000;

/** The most stops of the Tab key within one field for a date and a time. */
const MOST_PARTS = 8;

const RULES = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa", "best-practice"];

/**
 * One sentence for each defect of the page as it is now; empty when it has none. With `keyboard` the page is walked
 * through with the Tab key as well, before anything else: a control that had the focus changes where Tab goes next.
 * The page is left as it was: its size, where it and its regions are scrolled to, its focus and what is selected there.
 */
export async function defectsOf(page: Page, { keyboard = false } = {}): Promise<string[]> {
  await settle(page);
  const before = await page.evaluateHandle(() => {
    const { selectionStart: from = null, selectionEnd: to = null } = document.activeElement as HTMLInputElement;
    return {
      focus: document.activeElement,
      selected: from === null || to === null ? null : ([from, to] as const),
      at: [scrollX, scrollY] as const,
      scrolled: [...document.querySelectorAll("body *")]
        .filter((region) => region.scrollLeft !== 0 || region.scrollTop !== 0)
        .map((region) => ({ region, left: region.scrollLeft, top: region.scrollTop })),
    };
  });
  const defects = keyboard ? await byKeyboard(page) : [];
  const size = page.viewportSize();
  if (size !== null) {
    try {
      await page.setViewportSize(NARROW);
      const narrow = [...(keyboard ? await byKeyboard(page) : []), ...(await sideways(page))];
      defects.push(...narrow.map((defect) => `at ${NARROW.width} px ${defect}`));
    } finally {
      if (!page.isClosed()) await page.setViewportSize(size);
    }
  }
  defects.push(...(await readByAxe(page)), ...(await withoutTitle(page)), ...(await withoutRing(page)));
  defects.push(...(await sideways(page, "200%")).map((defect) => `with text at 200 % ${defect}`));
  await before.evaluate(({ focus, selected, at, scrolled }) => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    if (focus instanceof HTMLElement && focus !== document.body) focus.focus({ preventScroll: true });
    if (selected !== null) (focus as HTMLInputElement).setSelectionRange(...selected);
    for (const { region, left, top } of scrolled) region.scrollTo(left, top);
    scrollTo(...at);
  });
  return defects;
}

/** What the page shows in place of the one that was asked for, or undefined. */
export async function shownInstead(page: Page): Promise<string | undefined> {
  const headings = await page.locator("h1").allTextContents();
  return SHOWN_INSTEAD.find((each) => headings.includes(each));
}

/**
 * What a walk with the Tab key depends on, whatever the names and numbers: the controls of the page, each kind once, and
 * what stays in place when the page moves and may cover them.
 */
export async function controlsOf(page: Page): Promise<string> {
  const kinds = await page.evaluate((selector) => {
    const names = [...document.querySelectorAll<HTMLElement>(selector)].map((control) => {
      const { type = "", name = "" } = control as HTMLInputElement;
      const region = control.parentElement?.closest(".overflow-x-auto") ? "in a table" : "";
      return [control.tagName, type, name, control.dataset.testid ?? "", control.className, region].join(" ");
    });
    const inPlace = [...document.querySelectorAll<HTMLElement>("body *")]
      .filter((each) => ["fixed", "sticky"].includes(getComputedStyle(each).position))
      .map((each) => `${each.tagName} in place ${each.className} ${each.style.cssText}`);
    return [...new Set([...names, ...inPlace])].join("\n");
  }, CONTROLS);
  return kinds.replace(/[0-9a-f]{12,}/g, "");
}

/** Waits for the transitions under way: a colour between two others is no colour of the page. */
async function settle(page: Page): Promise<void> {
  await page.evaluate(async (longest) => {
    const ends = document
      .getAnimations()
      .filter((animation) => animation.effect?.getComputedTiming().iterations !== Number.POSITIVE_INFINITY)
      .map((animation) => animation.finished.catch(() => undefined));
    await Promise.race([Promise.all(ends), new Promise((done) => setTimeout(done, longest))]);
  }, SETTLE_MS);
}

async function readByAxe(page: Page): Promise<string[]> {
  if (!(await page.evaluate(() => "axe" in window))) await page.evaluate(axe.source);
  const results = await page.evaluate(
    (values) =>
      (window as unknown as { axe: typeof axe }).axe.run(
        // The tools of `next dev` are not the Console.
        { exclude: [["nextjs-portal"]] },
        { runOnly: { type: "tag", values }, resultTypes: ["violations", "incomplete"] },
      ),
    RULES,
  );
  // What axe could not decide counts as a defect too: nobody would look at it otherwise. But not the contrast of a cell
  // that the edge of its scrolling table cuts off: every pair of colours is computed by the Console's design-system test.
  const undecided = results.incomplete
    .map((found) => ({
      ...found,
      nodes: found.nodes.filter((node) => !(node.any.length > 0 && node.any.every(isCutOff))),
    }))
    .filter(({ nodes }) => nodes.length > 0);
  return [
    ...results.violations.map((found) => ({ found, how: found.help })),
    ...undecided.map((found) => ({ found, how: `cannot be decided: ${found.help}` })),
  ].map(({ found, how }) => {
    const places = found.nodes.map(
      (node) => `${node.target.join(" ")} ${node.html.slice(0, 160)} ${node.any[0]?.message ?? ""}`,
    );
    return `${found.id} (${found.impact ?? "unknown"}): ${how}\n    ${places.join("\n    ")}`;
  });
}

function isCutOff(check: CheckResult): boolean {
  return (check.data as { messageKey?: string } | null)?.messageKey === "elmPartiallyObscured";
}

async function withoutTitle(page: Page): Promise<string[]> {
  const title = await page.title();
  const heading = (await page.locator("h1").allTextContents())[0] ?? "";
  if (title === `${heading} · ${PRODUCT}`) return [];
  // The page of one thing says what kind of thing it is, but not when something else is shown in its place.
  const own = title.endsWith(` · ${PRODUCT}`) && title.length > ` · ${PRODUCT}`.length;
  if (own && !SHOWN_INSTEAD.includes(heading)) return [];
  return [`the title says "${title}" where the page says "${heading}" (WCAG 2.4.2)`];
}

/** Gives the focus to each control in turn, as the Tab key does. */
async function withoutRing(page: Page): Promise<string[]> {
  return page.evaluate((selector) => {
    const defects: string[] = [];
    for (const control of document.querySelectorAll<HTMLElement>(`${selector}, [tabindex]`)) {
      if (!control.checkVisibility({ visibilityProperty: true })) continue;
      control.focus({ focusVisible: true, preventScroll: true } as FocusOptions);
      const { outlineStyle, outlineWidth, outlineColor } = getComputedStyle(control);
      const drawn = outlineStyle !== "none" && Number.parseFloat(outlineWidth) >= 2 && !/, 0\)$/.test(outlineColor);
      if (document.activeElement === control && drawn) continue;
      defects.push(`no focus ring (WCAG 2.4.7): ${control.outerHTML.slice(0, 160)}`);
    }
    return defects;
  }, CONTROLS);
}

/**
 * Tabs through the page once, as a person without a mouse does: each control gets the focus, in the order of the page,
 * nothing holds it, and a part of it at least can be seen (WCAG 2.1.1, 2.1.2, 2.4.3, 2.4.11).
 */
async function byKeyboard(page: Page): Promise<string[]> {
  const wanted = await page.evaluate((selector) => {
    // The tools of `next dev` are not the Console.
    for (const tools of document.querySelectorAll<HTMLElement>("nextjs-portal")) tools.inert = true;
    const groups = new Set<string>();
    const stops = [...document.querySelectorAll<HTMLElement>(`${selector}, [tabindex="0"]`)].filter((control) => {
      if (!control.checkVisibility({ visibilityProperty: true })) return false;
      // The arrow keys move within a group of radio buttons: Tab reaches the chosen one, or the first.
      if (!(control instanceof HTMLInputElement) || control.type !== "radio") return true;
      const group = [...document.querySelectorAll<HTMLInputElement>("input[type=radio]:enabled")].filter(
        (each) => each.name === control.name && each.form === control.form,
      );
      const key = `${control.name} ${[...document.forms].indexOf(control.form as HTMLFormElement)}`;
      if (groups.has(key) || control !== (group.find((each) => each.checked) ?? group[0])) return false;
      groups.add(key);
      return true;
    });
    stops.forEach((control, index) => {
      control.dataset.tabStop = String(index);
    });
    // From the top of the page.
    document.body.tabIndex = -1;
    document.body.focus({ preventScroll: true });
    document.body.removeAttribute("tabindex");
    return stops.map((control) => control.outerHTML.slice(0, 160));
  }, CONTROLS);
  const defects: string[] = [];
  let parts = 0;
  for (let index = 0; index < wanted.length; index += 1) {
    await page.keyboard.press("Tab");
    const at = await page.evaluate(lookAtFocus);
    if (at.inParts && at.stop === String(index - 1) && parts < MOST_PARTS) {
      parts += 1;
      index -= 1;
      continue;
    }
    parts = 0;
    if (at.stop !== String(index)) {
      defects.push(`Tab ${index + 1} went to ${at.html} and not to ${wanted[index]} (WCAG 2.1.1, 2.1.2, 2.4.3)`);
      break;
    }
    if (!at.seen) defects.push(`the focus cannot be seen (WCAG 2.4.11) on ${at.html}`);
  }
  await page.evaluate(() => {
    for (const control of document.querySelectorAll<HTMLElement>("[data-tab-stop]")) delete control.dataset.tabStop;
    // On a page with no other control the link "Skip to content" would still stand over what it covers.
    (document.activeElement as HTMLElement | null)?.blur();
    // The focus moved the tables along.
    for (const region of document.querySelectorAll("body *")) {
      if (region.scrollLeft !== 0 || region.scrollTop !== 0) region.scrollTo(0, 0);
    }
  });
  return defects;
}

/** Runs in the page: which control has the focus, and whether any of 9 by 9 points of it is on top of what is there. */
function lookAtFocus(): { stop: string | undefined; inParts: boolean; seen: boolean; html: string } {
  const control = document.activeElement as HTMLElement;
  const STEPS = [0.02, 0.14, 0.26, 0.38, 0.5, 0.62, 0.74, 0.86, 0.98];
  const seen = [...control.getClientRects()].some((box) =>
    STEPS.some((down) =>
      STEPS.some((right) => {
        const top = document.elementFromPoint(box.x + box.width * right, box.y + box.height * down);
        return top !== null && control.contains(top);
      }),
    ),
  );
  return {
    stop: control.dataset.tabStop,
    // A date has a day, a month, a year and a calendar to stop at.
    inParts: control instanceof HTMLInputElement && /^(date|time|month|week)/.test(control.type),
    seen,
    html: control.outerHTML.slice(0, 160),
  };
}

/** The page scrolls to the side (WCAG 1.4.10 and 1.4.4). A table may, inside a region of its own. */
async function sideways(page: Page, textSize = ""): Promise<string[]> {
  const { width, room } = await page.evaluate((size) => {
    const root = document.documentElement;
    const before = root.style.fontSize;
    if (size !== "") root.style.fontSize = size;
    const measured = { width: root.scrollWidth, room: root.clientWidth };
    root.style.fontSize = before;
    return measured;
  }, textSize);
  return width > room ? [`the page scrolls sideways: ${width} px wide in ${room} px`] : [];
}
