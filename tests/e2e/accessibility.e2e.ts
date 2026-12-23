// Slice 42: the accessibility scan of the journeys (support/accessibility.ts) sees what it is there to see. Each page
// below has one defect; a scan that lets one through would let the Console's through too.
import { defectsOf } from "./support/accessibility.ts";
import { expect, scanned, test } from "./support/test.ts";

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
    says: 'the title says "Airverse Console"',
  },
  {
    name: "the title of the page that was asked for, over another",
    html: page("<p>Nothing here</p>", { title: "Incident · Airverse Console" }).replace(
      "<h1>Apps",
      "<h1>Page not found",
    ),
    says: 'the title says "Incident',
  },
  {
    name: "a focus ring in no colour",
    html: page("<button>Add</button>", { style: "button:focus-visible { outline-color: transparent; }" }),
    says: "no focus ring",
  },
  {
    name: "a control without a focus ring",
    html: page("<button>Add</button>", { style: "button:focus-visible { outline: none; }" }),
    says: "no focus ring",
  },
  {
    name: "a page wider than a phone",
    html: page("<p style='width:400px'>Nothing yet</p>"),
    says: "at 320 px the page scrolls sideways",
  },
  {
    name: "a page that large text makes too wide",
    html: page("<p style='width:60rem'>Nothing yet</p>", {
      style: "@media (max-width: 400px) { p { width: auto !important } }",
    }),
    says: "with text at 200 % the page scrolls sideways",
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
  {
    name: "a control beyond the edge of a table that scrolls",
    html: page(
      "<div style='width:200px;overflow-x:clip'><div style='width:600px;padding-left:300px'><button>One</button></div></div>",
    ),
    says: "cannot be seen",
  },
];

test("the accessibility scan names each kind of defect, and none on a page without one", async ({ page: tab }) => {
  const date = "<label>From <input type='date' style='height:24px'></label>";
  const radios =
    "<label><input type='radio' name='a'>One</label><p><label><input type='radio' name='a'>Two</label></p>";
  const tall = "<section aria-label='List' tabindex='0' style='height:2000px'><p>Long</p></section>";
  await tab.setContent(
    page(`<p>Nothing yet</p><a href='/apps/new'>New App</a>${date}${radios}<button>Apply</button>${tall}`),
  );
  expect(await defectsOf(tab, { keyboard: true })).toEqual([]);
  // The walk ends on the only control, and this one covers the heading while it has the focus.
  const skip = "main:focus { outline: none } a { position:absolute; top:-99px } a:focus { top:0; background:#000 }";
  await tab.setContent(
    page("<p>Nothing yet</p>", { style: skip }).replace(
      "<main>",
      "<a href='#main'>Skip to content</a><main id='main'>",
    ),
  );
  expect(await defectsOf(tab, { keyboard: true })).toEqual([]);
  for (const { name, html, says } of DEFECTS) {
    await tab.setContent(html);
    const defects = await defectsOf(tab, { keyboard: true });
    expect(defects.join("\n"), name).toContain(says);
  }
});

test("the scan leaves the page as it was: its size, its focus, its text size", async ({ page: tab }) => {
  const table =
    "<section aria-label='Table' tabindex='0' style='overflow-x:auto'><p style='width:2000px'>Wide</p></section>";
  const list = `<section aria-label='List' tabindex='0' style='height:80px;overflow-y:auto'>${"<p><button>Three</button></p>".repeat(9)}</section>`;
  const field = "<label>Name <input value='Acme Inc'></label>";
  await tab.setContent(page(`<button>One</button>${field}${table}${list}<p style='height:3000px'>Long</p>`));
  await tab.evaluate(() => {
    document.querySelector("section")?.scrollTo(300, 0);
    document.querySelector("section + section")?.scrollTo(0, 40);
    const field = document.querySelector("input") as HTMLInputElement;
    field.focus();
    field.setSelectionRange(1, 3);
  });
  await tab.evaluate(() => scrollTo(0, 500));
  const state = () =>
    tab.evaluate(() => ({
      focused: document.activeElement?.tagName,
      selected: [document.querySelector("input")?.selectionStart, document.querySelector("input")?.selectionEnd],
      scrolled: scrollY,
      size: [innerWidth, innerHeight],
      table: document.querySelector("section")?.scrollLeft,
      list: document.querySelector("section + section")?.scrollTop,
      text: document.documentElement.style.fontSize,
    }));
  const before = await state();
  await defectsOf(tab, { keyboard: true });
  expect(await state()).toEqual(before);
});

test("a page that moves on in the middle of a scan is scanned where it arrives", async ({ page: tab }) => {
  // It loads itself again, once, while it is looked at; the second time it is the very same page.
  const again = "if (!sessionStorage.again) { sessionStorage.again = 1; setTimeout(() => location.reload(), 60); }";
  const html = page(`<script>${again}</script><p>One</p><button></button>`);
  await tab.route("**/apps", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  await tab.goto("/apps");
  const { defects } = await scanned(() => tab.getByText("One").click());
  expect(defects.join("\n")).toContain("button-name");
  expect(await tab.evaluate(() => innerWidth)).toBe(1280);
});

test("a link followed in the middle of a scan is no defect of the page it leaves", async ({ page: tab }) => {
  // As Next.js follows a link: the address and the page change at once, without a load, and the title a while later.
  const follow = `<script>addEventListener("focusin", () => {
    if (location.pathname !== "/apps") return;
    history.pushState(null, "", "/incidents");
    document.querySelector("h1").textContent = "Incidents";
    document.title = "";
    setTimeout(() => { document.title = "Incidents · Airverse Console"; }, 3_000);
  })</script>`;
  // A control that no page above has: the walk with the Tab key, which sets it off, is made once for each set of them.
  const html = page(`${follow}<p>One</p><button name="followed">Add</button>`);
  await tab.route("**/apps", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  await tab.goto("/apps");
  const { defects, routes } = await scanned(() => tab.getByText("One").click());
  expect(defects).toEqual([]);
  expect(routes).toEqual(["/incidents"]);
});

test("a page that changes by itself in the middle of a scan is looked at again, and its defects are told", async ({
  page: tab,
}) => {
  // As the page of a Build does while an Assessment runs: it asks for itself again, and a control goes away. Here at the
  // second press of Tab, before that control has its turn.
  const leave = (times: number) => `<script>let presses = 0; addEventListener("keydown", () => {
    presses += 1;
    if (presses === 2 && sessionStorage.length < ${times}) {
      sessionStorage.setItem(String(sessionStorage.length), "gone");
      document.querySelector("[name=leaving]")?.remove();
      setTimeout(() => { presses = 0; }, 300);
    }
  })</script>`;
  const controls = ["one", "two", "leaving", "three"].map((name) => `<button name="${name}">${name}</button>`).join("");
  let html = page(`${leave(1)}<p>Shown</p>${controls}`);
  await tab.route("**/apps", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  await tab.goto("/apps");
  expect((await scanned(() => tab.getByText("Shown").click())).defects).toEqual([]);
  expect(await tab.locator("[name=leaving]").count()).toBe(0);
  // A page that changes all the time does not hide a defect of its own.
  html = page(`<script>setInterval(() => { document.querySelector("output").textContent += "."; }, 5)</script>
    <p>Shown</p><output></output><button name="nameless"></button>`);
  await tab.goto("/apps");
  expect((await scanned(() => tab.getByText("Shown").click())).defects.join("\n")).toContain("button-name");
  // It is never the page that was seen before: left here, so that it is not looked at once more at the end.
  await scanned(() => tab.goto("about:blank").then(() => undefined));
});

test("a page seen before is looked at again when what a person meets has changed", async ({ page: tab }) => {
  let html = "";
  await tab.route("**/apps", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  const seen = async (body: string): Promise<string> => {
    html = body;
    await tab.goto("/apps");
    return (await scanned(() => tab.getByText("Shown").click())).defects.join("\n");
  };
  const good = "<p style='width:100px'>Shown</p><button>Add</button>";
  expect(await seen(page(good))).toBe("");
  expect(await seen(page(good, { title: "Airverse Console" }))).toContain("the title says");
  expect(await seen(page(good.replace("100px", "900px")))).toContain("scrolls sideways");
  // Below the text and over the button.
  const covered = "<div style='position:fixed;inset:106px 0 0;background:#000'></div>";
  expect(await seen(page(good + covered))).toContain("cannot be seen");
});

test("a title that comes a moment after its page is waited for, and one that never comes is a defect", async ({
  page: tab,
}) => {
  // Next.js takes the title of the last page away before it gives the next one its own.
  const late = `<script>setTimeout(() => { document.title = "Apps · Airverse Console"; }, 700)</script>`;
  let html = page(`${late}<p>Shown</p>`, { title: "" });
  await tab.route("**/apps", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  await tab.goto("/apps");
  expect((await scanned(() => tab.getByText("Shown").click())).defects).toEqual([]);
  html = page("<p>Shown</p>", { title: "" });
  await tab.goto("/apps");
  expect((await scanned(() => tab.getByText("Shown").click())).defects.join("\n")).toContain('the title says ""');
});

test("a page that shows another in its place is not counted as opened", async ({ page: tab }) => {
  const title = "Page not found · Airverse Console";
  const html = page("<p>Nothing here</p>", { title }).replace("<h1>Apps", "<h1>Page not found");
  await tab.route("**/apps", (route) => route.fulfill({ contentType: "text/html; charset=utf-8", body: html }));
  await tab.goto("/apps");
  const { defects, routes } = await scanned(() => tab.getByText("Nothing here").click());
  expect(defects).toEqual([]);
  expect(routes).toEqual(["Page not found"]);
});
