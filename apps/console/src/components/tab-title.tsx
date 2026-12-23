"use client";

import { useEffect } from "react";

/**
 * Names the tab after what is shown in place of a page: "Page not found", or that the page could not be loaded. Next.js
 * keeps the title of the page that was asked for once the browser has taken over. When the title of the next page is
 * the same as before, nobody else would put it back.
 */
export function TabTitle({ title }: { title: string }) {
  useEffect(() => {
    const before = document.title;
    document.title = title;
    return () => {
      if (document.title === title) document.title = before;
    };
  }, [title]);
  return null;
}
