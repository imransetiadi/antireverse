// The table styles the Policy screen's two tables share: 40 px rows, caption headers, Geist Mono data.
export const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
export const CELL = "h-10 px-3 py-2 align-middle";
export const DATA = `${CELL} code-3`;
// The first column stays in view while a table scrolls sideways inside its container (UIUX.md §13).
export const STICKY = "sticky start-0 bg-bg";
// With a name that a customer chose: at most two fifths of a phone, or it would cover the controls beside it.
export const STICKY_NAME = `${STICKY} min-w-32 wrap-anywhere`;
