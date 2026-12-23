// Slice 43: the parts that hostile input is made of. A string of random characters never gets past the first check of a
// parser; one made of the parser's own words, bent a little, does.
import fc from "fast-check";

/** Characters that parsers trip over: separators, escapes, what folds to another letter, halves of a pair. */
const ODD = [
  ..."%/\\.;:?#&=+[]{}()<>\"'`,|@!~^*$_- \t",
  "\u0000",
  "\u000b",
  "\u007f",
  "\u0085",
  "\u00a0",
  "\u00e9",
  "\u0130",
  "\u017f",
  "\u200b",
  "\u2028",
  "\u212a",
  "\ud800",
  "\udfff",
  "\ufeff",
  "\uff0e",
  "\uff0f",
  "\u{1f600}",
];

/** Percent escapes, whole, broken and doubled. */
const ESCAPES = [
  "%2f",
  "%2F",
  "%5c",
  "%2e",
  "%2E%2e",
  "%25",
  "%252f",
  "%00",
  "%",
  "%2",
  "%zz",
  "%c0%af",
  "%e2%82",
  "%41",
];

export const oddCharacter = fc.constantFrom(...ODD);
export const escaped = fc.constantFrom(...ESCAPES);

/** A few letters and digits, as names and ids are made of. */
export const word = fc.string({ unit: fc.constantFrom(..."abcdefxyzABZ0129"), minLength: 1, maxLength: 8 });

/** Anything a string can hold: any character, and often one of the odd ones, half of a pair among them. */
export const anything = fc.string({
  unit: fc.oneof(
    { weight: 3, arbitrary: fc.string({ unit: "binary", minLength: 1, maxLength: 1 }) },
    { weight: 1, arbitrary: oddCharacter },
  ),
  maxLength: 24,
});

/** Joined pieces: the known words of a parser, odd characters, escapes and plain words. */
export function madeOf(...known: string[]): fc.Arbitrary<string> {
  const piece = fc.oneof(
    { weight: 6, arbitrary: fc.constantFrom(...known) },
    { weight: 3, arbitrary: word },
    { weight: 2, arbitrary: oddCharacter },
    { weight: 2, arbitrary: escaped },
    { weight: 1, arbitrary: anything },
  );
  return fc.array(piece, { maxLength: 12 }).map((pieces) => pieces.join(""));
}

/** `text` with a few letters in the other case, written as escapes, or with something put in between. */
export function bent(text: string): fc.Arbitrary<string> {
  const change = fc.oneof(
    { weight: 12, arbitrary: fc.constant((letter: string) => letter) },
    { weight: 2, arbitrary: fc.constant((letter: string) => letter.toUpperCase()) },
    {
      weight: 2,
      arbitrary: fc.constant((letter: string) => `%${letter.charCodeAt(0).toString(16).padStart(2, "0")}`),
    },
    {
      weight: 1,
      arbitrary: fc.constant((letter: string) => `%25${letter.charCodeAt(0).toString(16).padStart(2, "0")}`),
    },
    { weight: 1, arbitrary: oddCharacter.map((odd) => (letter: string) => `${odd}${letter}`) },
    { weight: 1, arbitrary: escaped.map((written) => (letter: string) => `${written}${letter}`) },
  );
  return fc
    .array(change, { minLength: text.length, maxLength: text.length })
    .map((changes) => [...text].map((letter, at) => changes[at]?.(letter) ?? letter).join(""));
}

/** Names that JavaScript treats in a way of its own, and plain ones. */
export const fieldName = fc.oneof(
  fc.constantFrom("__proto__", "constructor", "prototype", "toString", "length", "0", "", "a", "user", "token"),
  word,
);

/** Paths as lodash follows them. */
const objectPath = fc.constantFrom(
  "constructor.prototype.a",
  "a.constructor.prototype.b",
  "constructor[prototype][a]",
  '["constructor"].prototype.a',
);

/** A JSON value, with names of that kind. */
export const json: fc.Arbitrary<unknown> = fc.letrec((tie) => ({
  value: fc.oneof(
    { depthSize: "small", withCrossShrink: true },
    fc.oneof(
      fc.constantFrom(null, true, false, 0, -0, 1e308, 1e21, -1),
      fc.string({ unit: "binary", maxLength: 8 }),
      fieldName,
      objectPath,
    ),
    fc.array(tie("value"), { maxLength: 4 }),
    // As text, so that a name can come twice and `__proto__` is a name like any other.
    fc
      .array(fc.tuple(fieldName, tie("value")), { maxLength: 4 })
      .map((fields) =>
        JSON.parse(`{${fields.map(([name, value]) => `${JSON.stringify(name)}:${JSON.stringify(value)}`).join(",")}}`),
      ),
  ),
})).value;

/** A value that nobody expects. */
export const oddValue = fc.oneof(json, anything, fc.constantFrom(undefined, 2 ** 53, 1e300, -0));

/** Every place in `value` where something stands, however deep: the way to it. */
export function placesIn(value: unknown, way: readonly string[] = []): (readonly string[])[] {
  const within = typeof value === "object" && value !== null ? Object.entries(value) : [];
  return [...(way.length > 0 ? [way] : []), ...within.flatMap(([key, each]) => placesIn(each, [...way, key]))];
}

/** What holds the thing at `place` in `value`. */
const holderOf = (value: unknown, place: readonly string[]): Record<string, unknown> =>
  place.slice(0, -1).reduce((at, key) => (at as Record<string, unknown>)[key], value) as never;

/** A copy of `whole` with `value` at `place`. */
export function withAt(whole: unknown, place: readonly string[], value: unknown): unknown {
  const copy = structuredClone(whole);
  holderOf(copy, place)[place.at(-1) as string] = value;
  return copy;
}

/** A value like `whole` with one part of it changed: another value, a bent text, gone, twice, or with a member more. */
export function changed(whole: unknown, values: fc.Arbitrary<unknown>): fc.Arbitrary<unknown> {
  return fc.constantFrom(...placesIn(whole)).chain((place) => {
    const last = place.at(-1) as string;
    const parentOf = (copy: unknown) => holderOf(copy, place);
    const now = parentOf(whole)[last];
    const other =
      typeof now === "string"
        ? fc.oneof(values, bent(now), fc.constantFrom(`${now}\n`, ` ${now}`, now.toUpperCase(), now.slice(1)))
        : typeof now === "number"
          ? fc.oneof(values, fc.constantFrom(now + 1, now - 1, -now, now + 0.5, now * 1e12, String(now)))
          : values;
    return fc
      .tuple(fc.constantFrom("replace", "replace", "replace", "remove", "again", "more"), other, fieldName)
      .map(([how, value, name]) => {
        const copy = structuredClone(whole);
        const parent = parentOf(copy);
        if (how === "remove") {
          if (Array.isArray(parent)) parent.splice(Number(last), 1);
          else delete parent[last];
        } else if (how === "again" && Array.isArray(parent)) parent.push(structuredClone(now));
        else if (how === "more" && typeof now === "object" && now !== null && !Array.isArray(now)) {
          Object.defineProperty(parent[last] as object, name, {
            value,
            enumerable: true,
            configurable: true,
            writable: true,
          });
        } else parent[last] = value;
        return copy;
      });
  });
}
