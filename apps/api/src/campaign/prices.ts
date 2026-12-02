// The price table of the model engine (slice 15b, step C; ticket §7): a dated file in the repository. A price is
// read from it or there is none — never inferred from a similar model id, never assumed. An entry older than 90
// days prices nothing either: the model engine then stays off, and says why.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { type ModelPrice, type ModelPriceTable, ModelPriceTableSchema, SPEND_LIMITS } from "@antireverse/protocol";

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
  // JSON.parse keeps the last of two members with one name, silently: a model priced twice is refused instead.
  const repeated = repeatedModel(text);
  if (repeated !== null) throw new TypeError("The model price table names a model twice.");
  const table = ModelPriceTableSchema.safeParse(parsed);
  if (!table.success) throw new TypeError("The model price table is not valid.");
  return table.data;
}

/**
 * A member name that appears twice directly inside `models`, or null. A small scan of the text: strings (with their
 * escapes) are read as JSON reads them, and only names at that one depth are compared.
 */
function repeatedModel(text: string): string | null {
  const path: string[] = [];
  const seen = new Set<string>();
  let pendingKey: string | null = null;
  let last: string | null = null;
  for (let at = 0; at < text.length; at++) {
    const char = text[at];
    if (char === '"') {
      let end = at + 1;
      while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      try {
        last = JSON.parse(text.slice(at, end + 1)) as string;
      } catch {
        return null;
      }
      at = end;
    } else if (char === ":") {
      pendingKey = last;
    } else if (char === "{" || char === "[") {
      path.push(char === "{" ? (pendingKey ?? "") : "[");
      pendingKey = null;
      // An object opened as the value of a member of the top-level `models` object.
      if (char === "{" && path.length === 3 && path[1] === "models") {
        const name = path[2] as string;
        if (seen.has(name)) return name;
        seen.add(name);
      }
    } else if (char === "}" || char === "]") {
      path.pop();
      pendingKey = null;
    } else if (char === ",") {
      pendingKey = null;
    }
  }
  return null;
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
