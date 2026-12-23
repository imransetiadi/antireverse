"use client";

import { useEffect } from "react";

/** Room for the focus ring: 2 px with a 2 px offset (UIUX.md §4.1). */
const RING_PX = 4;

/** Scrolls a region just enough that `control` stands between the column that stays in place and the region's edge. */
function bringIntoView(region: Element, control: Element): void {
  const { left, right } = region.getBoundingClientRect();
  const box = control.getBoundingClientRect();
  const held = [...(control.closest("tr")?.querySelectorAll(".sticky") ?? [])]
    .find((cell) => !cell.contains(control))
    ?.getBoundingClientRect();
  // Written from right to left, the first column stands on the right and a scroll to the end counts down from 0.
  const mirrored = getComputedStyle(region).direction === "rtl";
  const from = (held && !mirrored ? Math.max(left, held.right) : left) + RING_PX;
  const to = (held && mirrored ? Math.min(right, held.left) : right) - RING_PX;
  const [before, after] = [from - box.left, box.right - to];
  // A control wider than the room shows its beginning.
  if (mirrored ? after > 0 : before <= 0 && after > 0) region.scrollLeft += mirrored ? after : Math.min(after, -before);
  else if (before > 0) region.scrollLeft -= mirrored ? Math.min(before, -after) : before;
}

/**
 * Slice 42: whoever moves through a wide table with the Tab key sees the control that has the focus (WCAG 2.4.11). The
 * browser leaves one alone that touches the edge of the region, and knows nothing of the first column, which stays in
 * place and covers others. Only for the keyboard: a table that moves under a mouse button takes the click away.
 */
export function FocusInView() {
  useEffect(() => {
    let byKeyboard = false;
    const onKey = () => {
      byKeyboard = true;
    };
    const onPointer = () => {
      byKeyboard = false;
    };
    const onFocus = ({ target }: FocusEvent) => {
      if (!byKeyboard || !(target instanceof Element)) return;
      const region = target.parentElement?.closest(".overflow-x-auto");
      if (region) bringIntoView(region, target);
    };
    document.addEventListener("keydown", onKey, true);
    document.addEventListener("pointerdown", onPointer, true);
    document.addEventListener("focusin", onFocus);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      document.removeEventListener("pointerdown", onPointer, true);
      document.removeEventListener("focusin", onFocus);
    };
  }, []);
  return null;
}
