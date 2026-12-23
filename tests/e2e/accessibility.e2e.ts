// Slice 42: the accessibility scan of the journeys (support/accessibility.ts) sees what it is there to see. Each page
// below has one defect; a scan that lets one through would let the Console's through too.
import { defectsOf } from "./support/accessibility.ts";
import { expect, test } from "./support/test.ts";

const page = (body: string, { title = "Apps · Airverse Console", style = "" } = {}): string =>
  `<!doctype html><html lang="en"><head><title>${title}</title><style>
    body { background: #000; color: #e0e0e0; margin: 0; font-size: 1rem; }
    a { color: #7cc4ff; } :focus-visible { outline: 2px solid #3c6; } ${style}
  </style></head><body><main><h1>Apps</h1>${body}</main></body></html>`;

const DEFECTS: ReadonlyArray<{ name: string; html: string; says: string }> = [
  { name: "a button without a name", html: page("<button></button>"), says: "button-name" },
  {
    name: "a name that leaves out what the button says",
    html: page('<button aria-label="End the session started today">End session</button>'),
    says: "label-content-name-mismatch",
  },
  { name: "grey text on black", html: page("<p style='color:#555'>Nothing yet</p>"), says: "color-contrast" },
  {
    name: "controls too small and too close",
    html: page("<button style='all:unset;width:12px;height:12px;display:inline-block'>a</button>".repeat(2)),
    says: "target-size",
  },
  {
    name: "a description outside its list",
    html: page("<dl><div><div><dt>Why</dt><dd>Stopped</dd></div></div></dl>"),
    says: "dlitem",
  },
  {
    name: "the title that every page had",
    html: page("<p>Nothing yet</p>", { title: "Airverse Console" }),
    says: "no title of its own",
  },
  {
    name: "a control without a focus ring",
    html: page("<button>Add</button>", { style: "button:focus-visible { outline: none; }" }),
    says: "no focus ring",
  },
  {
    name: "a page wider than a phone",
    html: page("<p style='width:400px'>Nothing yet</p>"),
    says: "scrolls sideways at 320 px",
  },
  {
    name: "a page that large text makes too wide",
    html: page("<p style='width:60rem'>Nothing yet</p>", {
      style: "@media (max-width: 400px) { p { width: auto !important } }",
    }),
    says: "scrolls sideways with text at 200 %",
  },
  {
    name: "an order of the Tab key that is not the order of the page",
    html: page("<button>One</button><button tabindex='2'>Two</button>"),
    says: "Tab 2 went to",
  },
  {
    name: "a control that keeps the focus",
    html: page("<button onkeydown='event.preventDefault()'>One</button><button>Two</button>"),
    says: "Tab 2 went to",
  },
  {
    name: "a control under a bar that stays in place",
    html: page("<div style='position:fixed;inset:0;background:#000'></div><button>One</button>"),
    says: "cannot be seen",
  },
];

test("the accessibility scan names each kind of defect, and none on a page without one", async ({ page: tab }) => {
  const date = "<label>From <input type='date' style='height:24px'></label>";
  await tab.setContent(page(`<p>Nothing yet</p><a href='/apps/new'>New App</a>${date}<button>Apply</button>`));
  expect(await defectsOf(tab, { keyboard: true })).toEqual([]);
  for (const { name, html, says } of DEFECTS) {
    await tab.setContent(html);
    const defects = await defectsOf(tab, { keyboard: true });
    expect(defects.join("\n"), name).toContain(says);
  }
});

test("the scan leaves the page as it was: its size, its focus, its text size", async ({ page: tab }) => {
  await tab.setContent(page("<button>One</button><button>Two</button><p style='height:3000px'>Long</p>"));
  await tab.getByRole("button", { name: "Two" }).focus();
  await tab.evaluate(() => scrollTo(0, 500));
  const state = () =>
    tab.evaluate(() => ({
      focused: document.activeElement?.textContent,
      scrolled: scrollY,
      size: [innerWidth, innerHeight],
      text: document.documentElement.style.fontSize,
    }));
  const before = await state();
  await defectsOf(tab, { keyboard: true });
  expect(await state()).toEqual(before);
});
