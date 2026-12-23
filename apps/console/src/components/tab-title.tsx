"use client";

import { useEffect } from "react";

/**
 * Names the tab after what is shown in place of a page: "Page not found", or that the page could not be loaded. Next.js
 * gives the tab the title of the page that was asked for, after a link even later than this component appears, so the
 * name is held as long as it stands. The title that was set aside is put back at the end: when the title of the next
 * page is the same, nobody else would.
 */
export function TabTitle({ title }: { title: string }) {
  useEffect(() => {
    let askedFor = document.title;
    const hold = () => {
      if (document.title === title) return;
      askedFor = document.title;
      document.title = title;
    };
    hold();
    const observer = new MutationObserver(hold);
    observer.observe(document.head, { childList: true, characterData: true, subtree: true });
    return () => {
      observer.disconnect();
      if (document.title === title) document.title = askedFor;
    };
  }, [title]);
  return null;
}
