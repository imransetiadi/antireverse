// The price table of the model engine (slice 15b, step C; ticket §7): a dated file in the repository. A price is
// read from it or there is none — never inferred from a similar model id, never assumed. An entry older than 90
// days prices nothing either: the model engine then stays off, and says why.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  type ModelPrice,
  type ModelPriceTable,
  ModelPriceTableSchema,
  readWith,
  SPEND_LIMITS,
} from "@antireverse/protocol";

export const PRICE_TABLE_PATH = fileURLToPath(new URL("../../config/model-prices.json", import.meta.url));

/** Reads and checks the price table. A file that is missing or not a price table throws a TypeError: the start fails. */
export function loadPriceTable(path: string = PRICE_TABLE_PATH): ModelPriceTable {
  let parsed: unknown;
  let text: string;
  try {
    text = readFileSync(path, "utf8");
    parsed = JSON.parse(text);
  } catch {
    throw new TypeError("The model price table cannot be read.");
  }
  // JSON.parse keeps the last of two members with one name, silently: a model or a rate written twice is refused.
  if (repeatedMember(text)) throw new TypeError("The model price table holds a member twice.");
  const table = readWith(ModelPriceTableSchema, parsed);
  if (!table.success) throw new TypeError("The model price table is not valid.");
  return table.data;
}

/**
 * Whether any object of the text holds one member name twice — anywhere: a model named twice, a rate written twice
 * inside one entry (step C second review). A small reader of its own: strings (with their escapes) are read as JSON
 * reads them, and every object keeps the names it has seen.
 */
function repeatedMember(text: string): boolean {
  /** The names seen in each open object; null for an open array. */
  const open: (Set<string> | null)[] = [];
  let last: string | null = null;
  for (let at = 0; at < text.length; at++) {
    const char = text[at];
    if (char === '"') {
      let end = at + 1;
      while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      try {
        last = JSON.parse(text.slice(at, end + 1)) as string;
      } catch {
        return false;
      }
      at = end;
    } else if (char === ":") {
      // The string before a colon is a member name of the innermost object.
      const names = open[open.length - 1];
      if (names !== null && names !== undefined && last !== null) {
        if (names.has(last)) return true;
        names.add(last);
      }
      last = null;
    } else if (char === "{") {
      open.push(new Set());
      last = null;
    } else if (char === "[") {
      open.push(null);
      last = null;
    } else if (char === "}" || char === "]") {
      open.pop();
      last = null;
    }
  }
  return false;
}

const DAY_MS = 86_400_000;

/** The price entry of exactly this model id, if the table has one that is not older than 90 days (nor from the future). */
export function priceOf(
  table: ModelPriceTable,
  model: string,
  now: Date,
): { ok: true; price: ModelPrice } | { ok: false; reason: "price_missing" | "price_stale" } {
  const entry = Object.hasOwn(table.models, model) ? table.models[model] : undefined;
  if (entry === undefined) return { ok: false, reason: "price_missing" };
  const age = now.getTime() - Date.parse(`${entry.as_of}T00:00:00.000Z`);
  if (!(age >= -DAY_MS) || age > SPEND_LIMITS.priceMaxAgeDays * DAY_MS) return { ok: false, reason: "price_stale" };
  return { ok: true, price: entry };
}
