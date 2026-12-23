// Slice 42: a control in a wide table that gets the focus from the keyboard is brought between the column that stays in
// place and the edge (WCAG 2.4.11). The browser's own part is seen by the journeys (tests/e2e/support/accessibility.ts).
import { fireEvent, render } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { FocusInView } from "@/components/focus-in-view.tsx";

const box = (left: number, right: number) => () => ({ left, right }) as DOMRect;

/** A region from 16 to 304 with a first column up to 116, scrolled by 100, and a button from `left` to `right`. */
function table(left: number, right: number): { region: HTMLElement; button: HTMLElement } {
  render(
    <>
      <FocusInView />
      <section className="overflow-x-auto">
        <table>
          <tbody>
            <tr>
              <th className="sticky">Alpha</th>
              <td>
                <button type="button">Remove</button>
              </td>
            </tr>
          </tbody>
        </table>
      </section>
    </>,
  );
  const region = document.querySelector("section") as HTMLElement;
  const button = document.querySelector("button") as HTMLElement;
  region.getBoundingClientRect = box(16, 304);
  (document.querySelector(".sticky") as HTMLElement).getBoundingClientRect = box(16, 116);
  button.getBoundingClientRect = box(left, right);
  region.scrollLeft = 100;
  return { region, button };
}

describe("FocusInView", () => {
  beforeEach(() => {
    document.body.innerHTML = "";
  });

  it.each([
    ["beyond the edge", 304, 388, 188],
    ["partly beyond the edge", 280, 320, 120],
    ["under the first column", 40, 100, 20],
    ["partly under the first column", 100, 160, 80],
    ["in view", 150, 250, 100],
    ["wider than the room: its beginning", 200, 700, 180],
  ])("a button %s", (_, left, right, scrolled) => {
    const { region, button } = table(left, right);
    fireEvent.keyDown(document.body, { key: "Tab" });
    button.focus();
    expect(region.scrollLeft).toBe(scrolled);
  });

  it.each([
    ["beyond the edge", -68, 16, 12],
    ["under the first column", 220, 280, 180],
    ["in view", 50, 150, 100],
    ["wider than the room: its beginning", -400, 100, 0],
  ])("written from right to left, a button %s", (_, left, right, scrolled) => {
    const { region, button } = table(left, right);
    region.style.direction = "rtl";
    (document.querySelector(".sticky") as HTMLElement).getBoundingClientRect = box(204, 304);
    fireEvent.keyDown(document.body, { key: "Tab" });
    button.focus();
    expect(region.scrollLeft).toBe(scrolled);
  });

  it("leaves the table alone under a pointer: it would take the click away", () => {
    const { region, button } = table(304, 388);
    fireEvent.keyDown(document.body, { key: "Tab" });
    fireEvent.pointerDown(button);
    button.focus();
    expect(region.scrollLeft).toBe(100);
  });
});
