// @vitest-environment node
// Slice 42: a page names itself in the title of its tab (WCAG 2.4.2). A screen reader says it at each navigation, and
// a person with six tabs of the Console open finds the one they want by it.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type MessageKey, t } from "@/lib/t.ts";

const APP = fileURLToPath(new URL("../src/app", import.meta.url));
const TITLE = /export const metadata: Metadata = \{ title: (?:\{ absolute: `\$\{)?t\("([^"]+)"\)/;
/** The page "not found" says it a second time to the browser (components/tab-title.tsx). */
const TITLE_BY_NAME =
  /const TITLE = `\$\{t\("([^"]+)"\)\} · [^`]+`;\nexport const metadata: Metadata = \{ title: \{ absolute: TITLE \} \}/;

const pages = readdirSync(APP, { recursive: true, encoding: "utf8" })
  .filter((file) => file.endsWith("page.tsx") || file === "not-found.tsx")
  .map((file) => {
    const source = readFileSync(join(APP, file), "utf8");
    const key = (TITLE.exec(source) ?? TITLE_BY_NAME.exec(source))?.[1];
    return { file: relative(".", file), title: key === undefined ? undefined : t(key as MessageKey) };
  });

describe("the title of each Console page", () => {
  it("covers every page", () => {
    expect(pages.length).toBeGreaterThanOrEqual(37);
  });

  it.each(pages)("$file has a title of its own", ({ title }) => {
    expect(title).toBeDefined();
    expect(title).not.toBe(t("meta.title"));
    // The root layout adds the name of the product.
    expect(title).not.toContain(t("brand"));
  });

  it("no two pages share one", () => {
    const titles = pages.map(({ title }) => title).filter((title) => title !== undefined);
    expect(titles.filter((title, index) => titles.indexOf(title) !== index)).toEqual([]);
  });

  it("the root layout ends each with the name of the product", () => {
    const layout = readFileSync(join(APP, "layout.tsx"), "utf8");
    expect(layout).toMatch(/template: `%s · \$\{t\("meta\.title"\)\}`/);
  });
});
