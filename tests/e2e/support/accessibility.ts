// Slice 42: what is checked of every state of a Console page that a journey reaches (UIUX.md §12, WCAG 2.2 AA).
// axe-core reads what a program can read: names, roles, contrast, landmarks, target sizes. The rest is measured here:
// a title of the page's own, a focus ring on every control, and no sideways scroll of the page at 320 px and with text
// at 200 %. What neither sees (does a name make sense, is the order of a page clear) stays a person's to judge.
import type { Page } from "@playwright/test";
import axe, { type CheckResult } from "axe-core";

/** The product name, which ends every title (apps/console/src/lib/messages/en.ts, `meta.title`). */
const PRODUCT = "Airverse Console";
/** The narrowest page of WCAG 1.4.10: 1280 px at 400 % zoom. */
const NARROW = { width: 320, height: 640 };
/** A transition (a button that was just enabled again) ends well before this. */
const SETTLE_MS = 1_000;

/** The most stops of the Tab key within one field for a date and a time. */
const MOST_PARTS = 8;

const RULES = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa", "best-practice"];

/**
 * One sentence for each defect of the page as it is now; empty when it has none. With `keyboard` the page is walked
 * through with the Tab key as well. The page is left as it was: its size, its scroll position and its focus.
 */
export async function defectsOf(page: Page, { keyboard = false } = {}): Promise<string[]> {
  await settle(page);
  const size = page.viewportSize();
  const before = await page.evaluateHandle(() => ({ focus: document.activeElement, at: [scrollX, scrollY] as const }));
  const defects = [...(await readByAxe(page)), ...(await withoutTitle(page)), ...(await withoutRing(page))];
  defects.push(...(await sideways(page, "with text at 200 %", { textSize: "200%" })));
  if (keyboard) defects.push(...(await byKeyboard(page)));
  if (size !== null) {
    await page.setViewportSize(NARROW);
    defects.push(...(await sideways(page, `at ${NARROW.width} px`)));
    if (keyboard) defects.push(...(await byKeyboard(page)).map((defect) => `at ${NARROW.width} px ${defect}`));
    await page.setViewportSize(size);
  }
  await before.evaluate(({ focus, at }) => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    if (focus instanceof HTMLElement && focus !== document.body) focus.focus({ preventScroll: true });
    scrollTo(...at);
  });
  return defects;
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
    const places = found.nodes.map((node) => `${node.target.join(" ")} ${node.html.slice(0, 160)}`);
    return `${found.id} (${found.impact ?? "unknown"}): ${how}\n    ${places.join("\n    ")}`;
  });
}

function isCutOff(check: CheckResult): boolean {
  return (check.data as { messageKey?: string } | null)?.messageKey === "elmPartiallyObscured";
}

async function withoutTitle(page: Page): Promise<string[]> {
  const title = await page.title();
  const own = title.endsWith(` · ${PRODUCT}`) && title.length > ` · ${PRODUCT}`.length;
  return own ? [] : [`the page has no title of its own (WCAG 2.4.2): "${title}"`];
}

/** Gives the focus to each control in turn, as the Tab key does. */
async function withoutRing(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const defects: string[] = [];
    const controls = document.querySelectorAll<HTMLElement>(
      "a[href], button:enabled, input:enabled, select:enabled, textarea:enabled, summary, [tabindex]",
    );
    for (const control of controls) {
      if (!control.checkVisibility({ visibilityProperty: true })) continue;
      control.focus({ focusVisible: true, preventScroll: true } as FocusOptions);
      const { outlineStyle, outlineWidth } = getComputedStyle(control);
      if (document.activeElement === control && outlineStyle !== "none" && Number.parseFloat(outlineWidth) >= 2)
        continue;
      defects.push(`no focus ring (WCAG 2.4.7): ${control.outerHTML.slice(0, 160)}`);
    }
    return defects;
  });
}

/**
 * Tabs through the page once, as a person without a mouse does: each control gets the focus, in the order of the page,
 * nothing holds it, and it is not under something else (WCAG 2.1.1, 2.1.2, 2.4.3, 2.4.11).
 */
async function byKeyboard(page: Page): Promise<string[]> {
  const wanted = await page.evaluate(() => {
    // The tools of `next dev` are not the Console.
    for (const tools of document.querySelectorAll<HTMLElement>("nextjs-portal")) tools.inert = true;
    const names = new Set<string>();
    const controls = [
      ...document.querySelectorAll<HTMLElement>(
        "a[href], button:enabled, input:enabled, select:enabled, textarea:enabled, summary, [tabindex='0']",
      ),
    ].filter((control) => {
      if (!control.checkVisibility({ visibilityProperty: true })) return false;
      // The arrow keys move within a group of radio buttons: Tab reaches the chosen one, or the first.
      if (!(control instanceof HTMLInputElement) || control.type !== "radio") return true;
      const group = [
        ...document.querySelectorAll<HTMLInputElement>(`input[type=radio][name="${control.name}"]`),
      ].filter((each) => each.form === control.form);
      const stop = group.find((each) => each.checked) ?? group[0];
      const key = `${control.name} ${[...document.forms].indexOf(control.form as HTMLFormElement)}`;
      if (stop !== control || names.has(key)) return false;
      names.add(key);
      return true;
    });
    controls.forEach((control, index) => {
      control.dataset.tabStop = String(index);
    });
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    getSelection()?.removeAllRanges();
    document.body.tabIndex = -1;
    document.body.focus({ preventScroll: true });
    document.body.removeAttribute("tabindex");
    return controls.map((control) => control.outerHTML.slice(0, 160));
  });
  const defects: string[] = [];
  let parts = 0;
  for (let index = 0; index < wanted.length; index += 1) {
    await page.keyboard.press("Tab");
    const at = await page.evaluate(() => {
      const control = document.activeElement as HTMLElement;
      const box = control.getClientRects()[0] ?? control.getBoundingClientRect();
      const top = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
      return {
        stop: control.dataset.tabStop,
        // A date has a day, a month, a year and a calendar to stop at.
        inParts: control instanceof HTMLInputElement && /^(date|time|month|week)/.test(control.type),
        html: control.outerHTML.slice(0, 160),
        hidden: !(top !== null && (control.contains(top) || top.contains(control))),
      };
    });
    if (at.inParts && at.stop === String(index - 1) && parts < MOST_PARTS) {
      parts += 1;
      index -= 1;
      continue;
    }
    parts = 0;
    if (at.hidden) defects.push(`has the focus where it cannot be seen (WCAG 2.4.11): ${at.html}`);
    if (at.stop !== String(index)) {
      defects.push(`Tab ${index + 1} went to ${at.html} and not to ${wanted[index]} (WCAG 2.1.1, 2.1.2, 2.4.3)`);
      break;
    }
  }
  await page.evaluate(() => {
    for (const control of document.querySelectorAll<HTMLElement>("[data-tab-stop]")) delete control.dataset.tabStop;
  });
  return defects;
}

/** The page scrolls to the side (WCAG 1.4.10 and 1.4.4). A table may, inside a region of its own. */
async function sideways(page: Page, when: string, { textSize = "" } = {}): Promise<string[]> {
  const { width, room } = await page.evaluate((size) => {
    const root = document.documentElement;
    const before = root.style.fontSize;
    if (size !== "") root.style.fontSize = size;
    const measured = { width: root.scrollWidth, room: root.clientWidth };
    root.style.fontSize = before;
    return measured;
  }, textSize);
  return width > room ? [`the page scrolls sideways ${when}: ${width} px wide in ${room} px`] : [];
}
