// TypeScript in, TypeScript out (slice 48a, D-343 and D-344). A file that passed the compiler passes it after Harden,
// and says the same when it runs: the compiler is asked, and the compiled files are run, once for all shapes.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateCode, parseSource } from "../src/babel.ts";
import { harden } from "../src/index.ts";
import { AFTER_REVIEW_SHAPES, HELPER, LAST_REVIEW_SHAPES, REVIEW_SHAPES } from "./typescript-shapes.ts";

interface Shape {
  code: string;
  /** Names that Harden 0.3.0 changed: none of them is left anywhere in the file. */
  gone?: string[];
  /** Names of things outside the file, or of a type: each is still there. */
  stays?: string[];
}

const LINE = "class Line { quantity = 2; }";

const SHAPES: Record<string, Shape> = {
  // A name inside a type annotation follows the name it stands for (D-343).
  classAsType: {
    code: `class Basket { items: number[] = []; } function size(basket: Basket): number { return basket.items.length; } export const out = size(new Basket());`,
    gone: ["Basket", "basket", "size"],
  },
  classReturn: {
    code: `class Basket { add(): Basket { return this; } } export const out = new Basket().add();`,
    gone: ["Basket"],
  },
  predicate: {
    code: `function isText(value: unknown): value is string { return typeof value === "string"; } export const out = isText(1);`,
    gone: ["isText", "value"],
  },
  asserts: {
    code: `function mustBe(value: unknown): asserts value is string { if (typeof value !== "string") throw new Error("no"); } export const out = mustBe;`,
    gone: ["mustBe", "value"],
  },
  typeofValue: {
    code: `const defaults = { size: 1 }; function make(over: typeof defaults): typeof defaults { return { ...defaults, ...over }; } export const out = make({ size: 2 });`,
    gone: ["defaults", "over"],
  },
  valueAndType: {
    code: `const Tier = { Free: 0, Pro: 1 } as const; type Tier = (typeof Tier)[keyof typeof Tier]; function label(tier: Tier): string { return tier === Tier.Pro ? "pro" : "free"; } export const out = label(Tier.Free);`,
    gone: ["Tier", "label", "tier"],
  },
  typeParamShadows: {
    code: `class Holder { held = 1; } function same<Holder>(value: Holder): Holder { return value; } export const out = [same(1), new Holder().held];`,
    gone: ["Holder", "same", "value"],
  },
  fnTypeParam: {
    code: `const value = 4; let check: (value: unknown) => value is string = (x): x is string => typeof x === "string"; export const out = [value, check(value)];`,
    gone: ["value", "check"],
  },
  propertyInType: {
    code: `const count = 3; function read(box: { count: number }): number { return box.count + count; } export const out = read({ count });`,
    gone: ["read", "box"],
    stays: ["count"],
  },
  genericArg: {
    code: `${LINE} const lines: Array<Line> = [new Line()]; const byName = new Map<string, Line>(); export const out = [lines.length, byName.size];`,
    gone: ["Line", "lines", "byName"],
  },
  castAs: {
    code: `${LINE} const raw: unknown = new Line(); const line = raw as Line; export const out = (<Line>raw).quantity + line.quantity;`,
    gone: ["Line"],
  },
  satisfies: {
    code: `${LINE} const line = new Line() satisfies Line; export const out = line.quantity;`,
    gone: ["Line"],
  },
  aliasOfClass: {
    code: `${LINE} type Lines = Line[]; interface Order { lines: Lines; first: Line } const order: Order = { lines: [], first: new Line() }; export const out = order.first.quantity;`,
    gone: ["Line", "order"],
    stays: ["Lines", "Order"],
  },
  extendsGeneric: {
    code: `class Base<T> { held?: T; } ${LINE} class Kept extends Base<Line> {} export const out = new Kept().held;`,
    gone: ["Line", "Base", "Kept"],
  },
  implementsI: {
    code: `interface Named { name: string } class Person implements Named { name = "a"; } const person: Named = new Person(); export const out = person.name;`,
    gone: ["Person", "person"],
    stays: ["Named"],
  },
  enumAsType: {
    code: `enum Tier { Free, Pro } function label(tier: Tier): string { return Tier[tier]!; } const chosen: Tier = Tier.Pro; export const out = label(chosen);`,
    gone: ["label", "chosen"],
    stays: ["Tier"],
  },
  namespaceType: {
    code: `namespace Shop { export interface Line { quantity: number } export const size = 2; } const line: Shop.Line = { quantity: Shop.size }; export const out = line.quantity;`,
    stays: ["Shop", "size"],
  },
  typeofMember: {
    code: `const local = { deep: 1 }; type Deep = typeof local.deep; const held: Deep = local.deep; export const out = held;`,
    gone: ["local", "held"],
  },
  fieldType: {
    code: `${LINE} class Order { first: Line = new Line(); private rest: Line[] = []; all(): Line[] { return [this.first, ...this.rest]; } } export const out = new Order().all().length;`,
    gone: ["Line", "Order"],
  },
  arrowType: {
    code: `${LINE} const total = (lines: Line[]): number => lines.reduce((sum: number, line: Line) => sum + line.quantity, 0); export const out = total([new Line()]);`,
    gone: ["Line", "total", "lines"],
  },
  thisPredicate: {
    code: `class Box { held?: string; isFull(): this is { held: string } { return this.held !== undefined; } } export const out = new Box().isFull();`,
    gone: ["Box"],
  },
  overloads: {
    code: `function pick(value: string): string; function pick(value: number): number; function pick(value: string | number): string | number { return value; } export const out = pick(1);`,
    gone: ["pick"],
  },
  abstractClass: {
    code: `abstract class Shape { abstract area(): number; twice(): number { return this.area() * 2; } } class Square extends Shape { area(): number { return 4; } } const shape: Shape = new Square(); export const out = shape.twice();`,
    gone: ["Shape", "Square", "shape"],
  },
  paramProps: {
    code: `class Line { constructor(public quantity: number, private readonly note: string) {} say(): string { return this.note + this.quantity; } } export const out = new Line(2, "n").say();`,
    gone: ["Line"],
  },
  keyofTypeof: {
    code: `const prices = { tea: 4, cake: 9 }; type Name = keyof typeof prices; function priceOf(name: Name): number { return prices[name]; } export const out = priceOf("tea");`,
    gone: ["prices", "priceOf"],
  },
  instanceType: {
    code: `${LINE} type Made = InstanceType<typeof Line>; const made: Made = new Line(); export const out = made.quantity;`,
    gone: ["Line", "made"],
  },
  indexSignature: {
    code: `const key = "a"; const table: { [key: string]: number } = { a: 1 }; export const out = table[key];`,
    gone: ["key", "table"],
  },
  mapped: {
    code: `const keys = ["a", "b"] as const; type Flags = { [name in (typeof keys)[number]]: boolean }; const flags: Flags = { a: true, b: false }; export const out = flags.a;`,
    gone: ["keys", "flags"],
  },
  constructorType: {
    code: `${LINE} const make: new () => Line = Line; export const out = new make().quantity;`,
    gone: ["Line", "make"],
  },
  tupleNames: {
    code: `const first = 1; const pair: [first: number, second: string] = [first, "b"]; export const out = pair;`,
    gone: ["first", "pair"],
  },
  generics: {
    code: `function wrap<Value>(value: Value): { value: Value } { return { value }; } export const out = wrap(3).value;`,
    gone: ["wrap"],
    stays: ["Value", "value"],
  },
  selfReference: {
    code: `class Line { next?: Line; quantity = 2; } function last(line: Line): Line { let current: Line = line; while (current.next) current = current.next; return current; } export const out = last(new Line()).quantity;`,
    gone: ["Line", "last", "line", "current"],
  },
  definite: {
    code: `class Line { quantity!: number; } let later!: Line; later = new Line(); export const out = later;`,
    gone: ["Line", "later"],
  },
  destructured: {
    code: `${LINE} function read({ quantity }: Line, [head]: Line[]): number { return quantity + (head?.quantity ?? 0); } export const out = read(new Line(), []);`,
    gone: ["Line", "read", "head"],
  },
  catchType: {
    code: `class Fault extends Error {} function run(): string { try { throw new Fault("x"); } catch (caught: unknown) { return caught instanceof Fault ? "fault" : "other"; } } export const out = run();`,
    gone: ["Fault", "caught"],
  },
  accessor: {
    code: `class Line { #held = 2; get quantity(): number { return this.#held; } set quantity(value: number) { this.#held = value; } } const line: Line = new Line(); line.quantity = 3; export const out = line.quantity;`,
    gone: ["Line", "value"],
  },
  constEnum: {
    code: `const enum Tier { Free = "free", Pro = "pro" } const chosen: Tier = Tier.Pro; export const out = chosen;`,
    gone: ["chosen"],
  },
  importEquals: {
    code: `namespace Shop { export const size = 2; } import size = Shop.size; export const out = size;`,
    stays: ["Shop"],
  },
  uniqueSymbol: {
    code: `const tag: unique symbol = Symbol("t"); interface Tagged { [tag]: number } const held: Tagged = { [tag]: 1 }; export const out = held[tag];`,
    gone: ["tag", "held"],
  },
  computedInType: {
    code: `const name = "size" as const; type Sized = { [name]: number }; const sized: Sized = { [name]: 2 }; export const out = sized.size;`,
    gone: ["name", "sized"],
  },
  innerShadow: {
    code: `${LINE} function inner(): number { class Line { other = 1; } const made: Line = new Line(); return made.other; } const kept: Line = new Line(); export const out = inner() + kept.quantity;`,
    gone: ["Line", "inner", "made", "kept"],
  },
  innerAlias: {
    code: `${LINE} function inner(): number { type Line = { other: number }; const made: Line = { other: 1 }; return made.other; } const kept: Line = new Line(); export const out = inner() + kept.quantity;`,
    gone: ["inner", "made", "kept"],
  },
  parameterShadowsTypeof: {
    code: `const value = 1; function sizes(value: string, other: typeof value): number { return other.length + value.length; } export const out = sizes("a", "b") + value;`,
    gone: ["value", "sizes", "other"],
  },
  laterParameter: {
    code: `function scale(first: number, second: typeof first): number { return first * second; } export const out = scale(2, 3);`,
    gone: ["scale", "first", "second"],
  },
  closureTypeof: {
    code: `function outer(seed: number) { return function inner(given: typeof seed): typeof seed { return given + seed; }; } export const out = outer(1)(2);`,
    gone: ["outer", "inner", "seed", "given"],
  },
  qualifiedTypeof: {
    code: `const config = { deep: { size: 1 } }; let held: typeof config.deep.size = 2; held += 1; export const out = held;`,
    gone: ["config", "held"],
  },
  declaredFunctionTypes: {
    code: `${LINE} declare function outside(line: Line): Line; function inside(line: Line): Line { return typeof outside === "function" ? outside(line) : line; } export const out = inside(new Line()).quantity;`,
    gone: ["Line", "inside"],
    stays: ["outside"],
  },
  interfaceMember: {
    code: `${LINE} interface Reader { read(line: Line): number; last: Line | undefined; make: () => Line } const reader: Reader = { read: (line) => line.quantity, last: undefined, make: () => new Line() }; export const out = reader.read(reader.make());`,
    gone: ["Line", "reader"],
    stays: ["Reader"],
  },
  constraint: {
    code: `${LINE} function first<Item extends Line>(items: Item[]): Item | undefined { return items[0]; } const fold = <Item extends Line>(items: Item[]): number => items.length; export const out = [first([new Line()]), fold([])];`,
    gone: ["Line", "first", "fold", "items"],
  },
  declaredField: {
    code: `${LINE} class Order { declare first: Line; static made: Line = new Line(); } export const out = Order.made.quantity;`,
    gone: ["Line", "Order"],
  },
  tupleOfClass: {
    code: `${LINE} const pair: [first: Line, second?: Line] = [new Line()]; export const out = pair[0].quantity;`,
    gone: ["Line", "pair"],
  },
  conditional: {
    code: `${LINE} type Held<T> = T extends Line ? number : string; const held: Held<Line> = 1; function pick<T>(value: T): T extends Line ? number : string { return (value instanceof Line ? 1 : "s") as T extends Line ? number : string; } export const out = [held, pick(new Line())];`,
    gone: ["Line", "held", "pick"],
  },
  restAndOptional: {
    code: `${LINE} function total(first?: Line, ...rest: Line[]): number { return (first?.quantity ?? 0) + rest.length; } export const out = total();`,
    gone: ["Line", "total", "first", "rest"],
  },
  patternAnnotation: {
    code: `const size = 2; function area({ size: side }: { size: number }): number { return side * size; } export const out = area({ size });`,
    gone: ["area", "side"],
    stays: ["size"],
  },
  genericClass: {
    code: `class Store<Item> { held: Item[] = []; put(item: Item): Store<Item> { this.held.push(item); return this; } } const store: Store<number> = new Store<number>().put(1); export const out = store.held.length;`,
    gone: ["Store", "store", "item"],
  },
  functionTypeInAnnotation: {
    code: `${LINE} const quantity = 3; const read: (line: Line, quantity: number) => Line = (line, extra) => { line.quantity += extra + quantity; return line; }; export const out = read(new Line(), 1).quantity;`,
    gone: ["Line", "read", "extra"],
  },
  enumMemberType: {
    code: `enum Tier { Free, Pro } const table: Record<Tier, string> = { [Tier.Free]: "f", [Tier.Pro]: "p" }; const pro: Tier.Pro = Tier.Pro; export const out = table[pro];`,
    gone: ["table", "pro"],
  },
  assignedLater: {
    code: `${LINE} let later: Line | undefined; function fill(): void { later = new Line(); } fill(); export const out = later;`,
    gone: ["Line", "later", "fill"],
  },
  forOfAnnotated: {
    code: `${LINE} const lines: Line[] = [new Line()]; let total = 0; for (const line of lines) { const held: Line = line; total += held.quantity; } export const out = total;`,
    gone: ["Line", "lines", "total", "held"],
  },
  arrowReturn: {
    code: `${LINE} const make = (): Line => new Line(); const makeAll = (count: number): Array<Line> => Array.from({ length: count }, make); export const out = makeAll(2).length;`,
    gone: ["Line", "make", "makeAll", "count"],
  },
  assertsThis: {
    code: `class Box { held?: string; fill(): asserts this is { held: string } { this.held = "x"; } } const box: Box = new Box(); box.fill(); export const out = box.held;`,
    gone: ["Box", "box"],
  },
  implementsClass: {
    code: `class Base { name = "a"; } class Person implements Base { name = "b"; } const person: Base = new Person(); export const out = person.name;`,
    gone: ["Base", "Person", "person"],
  },
  interfaceExtendsClass: {
    code: `${LINE} interface Counted extends Line { count: number } const counted: Counted = { quantity: 1, count: 2 }; export const out = counted.count;`,
    gone: ["Line", "counted"],
  },
  typeParameterDefault: {
    code: `${LINE} class Store<Item = Line> { held: Item[] = []; } function made<Item = Line>(items: Item[] = []): Item[] { return items; } export const out = [new Store().held.length, made().length];`,
    gone: ["Line", "Store", "made", "items"],
  },
  assertsOnly: {
    code: `function must(value: unknown): asserts value { if (!value) throw new Error("no"); } export const out = must;`,
    gone: ["must", "value"],
  },
  arrowPredicate: {
    code: `const isText = (value: unknown): value is string => typeof value === "string"; export const out = [1, "a"].filter(isText);`,
    gone: ["isText", "value"],
  },
  methodPredicate: {
    code: `${LINE} class Check { isLine(value: unknown): value is Line { return value instanceof Line; } } export const out = new Check().isLine(new Line());`,
    gone: ["Line", "Check", "value"],
  },
  parameterPropertyType: {
    code: `${LINE} class Order { constructor(private readonly first: Line, public rest: Line[] = []) {} size(): number { return this.first.quantity + this.rest.length; } } export const out = new Order(new Line()).size();`,
    gone: ["Line", "Order"],
    stays: ["first", "rest"],
  },
  indexedAccess: {
    code: `${LINE} const amount: Line["quantity"] = 3; type Key = keyof Line; const key: Key = "quantity"; export const out = [amount, key];`,
    gone: ["Line", "amount"],
  },
  typeOnlyExport: {
    code: `${LINE} const made: Line = new Line(); export type { Line }; export const out = made.quantity;`,
    gone: ["made"],
    stays: ["Line"],
  },
  exportedAlias: {
    code: `${LINE} export type Lines = Line[]; const lines: Lines = [new Line()]; export const out = lines.length;`,
    gone: ["Line", "lines"],
    stays: ["Lines"],
  },
  typeofInTypeArgument: {
    code: `const defaults = { size: 1 }; const copies: Array<typeof defaults> = [defaults]; const byKey = new Map<keyof typeof defaults, number>(); export const out = [copies.length, byKey.size];`,
    gone: ["defaults", "copies", "byKey"],
  },
  genericFunctionType: {
    code: `const same: <Holder>(value: Holder) => Holder = (value) => value; class Holder { held = 1; } export const out = [same(2), new Holder().held];`,
    gone: ["same", "Holder"],
  },
  nestedFunctionTypes: {
    code: `${LINE} const apply: (make: () => Line, each: (line: Line, index: number) => number) => number = (make, each) => each(make(), 0); export const out = apply(() => new Line(), (line) => line.quantity);`,
    gone: ["Line", "apply"],
  },

  // What is named in a signature is no use of a local of that name.
  methodSignature: {
    code: `function add(first: number, second: number): number { return first + second; } interface Calc { add(first: number, second: number): number } const calc: Calc = { add }; export const out = calc.add(1, 2);`,
    gone: ["calc"],
  },
  methodInAnnotation: {
    code: `function add(first: number, second: number): number { return first + second; } const calc: { add(first: number, second: number): number; sum: number } = { add, sum: 0 }; const sum = calc.add(1, 2); export const out = sum + calc.sum;`,
    gone: ["calc"],
  },
  getterSignature: {
    code: `const size = 3; interface Sized { get size(): number } const sized: Sized = { size }; export const out = sized.size;`,
    gone: ["sized"],
  },
  abstractMethodKey: {
    code: `function area(): number { return 1; } abstract class Shape { abstract area(): number; } class Square extends Shape { area(): number { return area() + 3; } } export const out = new Square().area();`,
    gone: ["Shape", "Square"],
  },
  overloadKey: {
    code: `function read(value: number): number { return value; } class Reader { read(value: string): string; read(value: number): number; read(value: string | number): string | number { return typeof value === "number" ? read(value) : value; } } export const out = new Reader().read(1);`,
    gone: ["Reader"],
  },
  // `this` as the first parameter is no parameter: the compiler takes it away.
  thisParameter: {
    code: `${LINE} function read(this: Line, extra: number): number { return this.quantity + extra; } export const out = read.call(new Line(), 1);`,
    gone: ["Line", "read", "extra"],
  },

  // A declared variable is the name of something outside the file (D-344). The run sets these globals.
  declaredConst: {
    code: `declare const buildVersion: string; export const out = typeof buildVersion === "string" ? buildVersion : "none";`,
    stays: ["buildVersion"],
  },
  declaredLet: {
    code: `declare let outsideCount: number; const doubled = outsideCount * 2; export const out = doubled;`,
    gone: ["doubled"],
    stays: ["outsideCount"],
  },
  declaredVar: {
    code: `declare var outsideFlag: boolean; const seen: typeof outsideFlag = outsideFlag; export const out = seen;`,
    gone: ["seen"],
    stays: ["outsideFlag"],
  },
  declaredGlobal: {
    code: `export {}; declare global { var sharedSetting: string; } const local = sharedSetting + "!"; export const out = local;`,
    gone: ["local"],
    stays: ["sharedSetting"],
  },
  declaredNamespace: {
    code: `declare namespace Outside { const inner: number; function call(): void; } export const out = typeof Outside;`,
    stays: ["Outside", "inner", "call"],
  },
  declaredClass: {
    code: `declare class OutsideThing { size: number; } export const out = typeof OutsideThing;`,
    stays: ["OutsideThing"],
  },
  declaredFunction: {
    code: `declare function outsideCall(value: number): number; function inside(value: number): number { return typeof outsideCall === "function" ? outsideCall(value) : value; } export const out = inside(2);`,
    gone: ["inside"],
    stays: ["outsideCall"],
  },
  declaredEnum: {
    code: `declare enum OutsideTier { Free, Pro } export const out = typeof OutsideTier;`,
    stays: ["OutsideTier"],
  },
  typeofDeclared: {
    code: `declare const outsideValue: number | undefined; const seen: typeof outsideValue = undefined; export const out = seen;`,
    gone: ["seen"],
    stays: ["outsideValue"],
  },
  // A name that is read as a type still changes where an import or an alias is all that the file has under it (D-348).
  typeOnlyImportAlias: {
    code: `import type { Shape as Outline } from "./helper.js"; const held: Outline = { area: 3 }; export const out = held.area;`,
    gone: ["Outline", "held"],
    stays: ["Shape"],
  },
  interfaceBesideFunction: {
    code: `function Options(): number { return 1; } interface Options { depth: number } function read(given: Options): number { return given.depth + Options(); } export const out = read({ depth: 2 });`,
    gone: ["Options", "read", "given"],
  },
  namespaceBesideFunction: {
    code: `function helper(): number { return 1; } namespace helper { export interface Version { deep: number } } const held: helper.Version = { deep: helper() }; export const out = held.deep;`,
    gone: ["helper", "held"],
    stays: ["Version"],
  },
  importEqualsAsType: {
    code: `namespace Shop { export interface Size { deep: number } } import Measure = Shop.Size; const held: Measure = { deep: 1 }; export const out = held.deep;`,
    gone: ["Measure", "held"],
    stays: ["Shop", "Size"],
  },
  // Slice 48b: where TypeScript wants a string and no expression, the string stays when strings are encrypted. A key
  // of a signature became the decoder's variable, and the name of a module was lost (D-346).
  stringKeySignature: {
    code: `interface Labels { "first-key": string; "method-key"(): number } const labels: Labels = { "first-key": "value one", "method-key": () => 2 }; export const out = [labels["first-key"], labels["method-key"]()];`,
    gone: ["labels"],
  },
  stringKeyTypeLiteral: {
    code: `type Sizes = { "small-size": number; readonly "large-size"?: number }; const sizes: Sizes = { "small-size": 1 }; export const out = [sizes["small-size"], "plain text"];`,
    gone: ["sizes"],
  },
  stringKeyAbstract: {
    code: `abstract class Figure { abstract "area-of"(): number; "side-len" = 2; } class Square extends Figure { "area-of"(): number { return this["side-len"] ** 2; } } export const out = new Square()["area-of"]();`,
    gone: ["Figure", "Square"],
  },
  stringKeyDeclared: {
    code: `declare class Remote { "far-key": string; "far-method"(): void; get "far-getter"(): number; } let remote: Remote | undefined; remote = undefined; export const out = [remote, "plain text"];`,
    gone: ["remote"],
    stays: ["Remote"],
  },
  moduleAugmented: {
    code: `declare module "./helper.js" { interface Shape { "added-key"?: string } } const shape: import("./helper.js").Shape = { area: 2, "added-key": "added text" }; export const out = [shape.area, shape["added-key"]];`,
    gone: ["shape"],
  },
  // The review of slice 48b: in an ambient declaration TypeScript takes a literal and no expression (TS1254).
  // (`declare global` is in the test of the text below: two files of one program cannot both declare a global.)
  ambientLiteral: {
    code: `declare const buildMode = "production"; declare namespace Depot { const currency = "euro"; } declare class Remote { static readonly kind = "far away"; } const shown: string = typeof buildMode === "undefined" ? "no mode" : buildMode; export const out = [shown, "plain text"];`,
    gone: ["shown"],
    stays: ["buildMode", "Depot", "Remote"],
  },
};

for (const [name, code] of [REVIEW_SHAPES, AFTER_REVIEW_SHAPES, LAST_REVIEW_SHAPES].flatMap(Object.entries)) {
  if (name in SHAPES) throw new Error(`two shapes are named ${name}`);
  SHAPES[name] = { code };
}

const NAMES = Object.keys(SHAPES);
const SEEDS = [7, 21, 1977];
const TSC = join(dirname(createRequire(import.meta.url).resolve("typescript/package.json")), "bin", "tsc");
const CONFIG = {
  compilerOptions: {
    strict: true,
    noUncheckedIndexedAccess: true,
    noImplicitOverride: true,
    target: "es2022",
    module: "esnext",
    moduleResolution: "bundler",
    lib: ["es2022"],
    types: [],
    rootDir: ".",
    outDir: "out",
  },
  include: ["listens", "input", ...SEEDS.map((seed) => `seed${seed}`)],
};
// The files with encrypted strings are compiled apart: they do not pass the compiler (the decoder is plain
// JavaScript), and while one file has an error of syntax the compiler says nothing about the types of any other.
const CONFIG_OF_STRINGS = { ...CONFIG, include: ["strings"] };
/** With strings, Harden stops at none: until slice 48b it stopped at `import("name")` in a type (D-346). */
const STOPS_WITH_STRINGS: string[] = [];
// Imports every compiled file and prints what each one exports as `out`.
const RUN = `import { readdirSync } from "node:fs";
Object.assign(globalThis, { buildVersion: "1.2.3", outsideCount: 4, outsideFlag: true, sharedSetting: "shared" });
const said = {};
for (const set of readdirSync("out")) {
  for (const file of readdirSync("out/" + set)) {
    try {
      const { out } = await import("./out/" + set + "/" + file);
      said[set + "/" + file] = JSON.stringify(out, (_key, value) => (typeof value === "function" ? "a function" : value)) ?? "nothing";
    } catch (error) {
      said[set + "/" + file] = "threw " + error;
    }
  }
}
process.stdout.write(JSON.stringify(said));
`;

function names(code: string): Set<string> {
  return new Set(code.match(/[\p{ID_Start}$_][\p{ID_Continue}$]*/gu) ?? []);
}

describe("TypeScript", () => {
  let folder = "";
  const hardened = new Map<string, string>();
  /** What the compiler says, by file. */
  const complaints = new Map<string, string[]>();
  let said: Record<string, string> = {};

  beforeAll(() => {
    folder = mkdtempSync(join(tmpdir(), "harden-typescript-"));
    writeFileSync(join(folder, "tsconfig.json"), JSON.stringify(CONFIG));
    writeFileSync(join(folder, "tsconfig.strings.json"), JSON.stringify(CONFIG_OF_STRINGS));
    // One file that the compiler must refuse: no complaint about it, and its silence about the others means nothing.
    mkdirSync(join(folder, "listens"));
    writeFileSync(join(folder, "listens", "wrong.ts"), `export const out: number = "text";`);
    writeFileSync(join(folder, "package.json"), JSON.stringify({ type: "module" }));
    writeFileSync(join(folder, "run.mjs"), RUN);
    mkdirSync(join(folder, "input"));
    writeFileSync(join(folder, "input", "helper.ts"), HELPER);
    for (const name of NAMES) writeFileSync(join(folder, "input", `${name}.ts`), SHAPES[name]?.code ?? "");
    for (const seed of SEEDS) {
      mkdirSync(join(folder, `seed${seed}`));
      writeFileSync(join(folder, `seed${seed}`, "helper.ts"), HELPER);
      for (const name of NAMES) {
        const result = harden({ "a.ts": SHAPES[name]?.code ?? "" }, { profile: "light", seed });
        const file = result.files[0];
        const code = file?.error === undefined ? (file?.code ?? "") : `harden: ${file.error}`;
        hardened.set(`seed${seed}/${name}`, code);
        writeFileSync(join(folder, `seed${seed}`, `${name}.ts`), code);
      }
    }
    // With its strings encrypted a file does not pass the compiler (the decoder is plain JavaScript); it still runs.
    mkdirSync(join(folder, "strings"));
    writeFileSync(join(folder, "strings", "helper.ts"), HELPER);
    for (const name of NAMES) {
      const options = { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } } as const;
      const file = harden({ "a.ts": SHAPES[name]?.code ?? "" }, options).files[0];
      const code = file?.error === undefined ? (file?.code ?? "") : `harden: ${file.error}`;
      hardened.set(`strings/${name}`, code);
      if (file?.error === undefined) writeFileSync(join(folder, "strings", `${name}.ts`), code);
    }
    const compile = (project: string): string => {
      try {
        return execFileSync(process.execPath, [TSC, "-p", project], { cwd: folder, encoding: "utf8", stdio: "pipe" });
      } catch (error) {
        return String((error as { stdout?: unknown }).stdout ?? error);
      }
    };
    compile("tsconfig.strings.json");
    for (const line of compile("tsconfig.json").split("\n")) {
      const at = /^(\w+\/\w+)\.ts\(/.exec(line);
      if (at?.[1] !== undefined) complaints.set(at[1], [...(complaints.get(at[1]) ?? []), line]);
    }
    said = JSON.parse(execFileSync(process.execPath, ["run.mjs"], { cwd: folder, encoding: "utf8" })) as Record<
      string,
      string
    >;
  }, 120_000);

  afterAll(() => {
    if (folder !== "") rmSync(folder, { recursive: true, force: true });
  });

  it("every shape passes the compiler and runs before Harden", () => {
    expect(complaints.get("listens/wrong")?.join("\n")).toMatch(/error TS2322/);
    expect(NAMES.flatMap((name) => complaints.get(`input/${name}`) ?? [])).toEqual([]);
    expect(NAMES.filter((name) => said[`input/${name}.js`] === undefined)).toEqual([]);
    expect(NAMES.filter((name) => said[`input/${name}.js`]?.startsWith("threw"))).toEqual([]);
    expect(said["input/declaredConst.js"]).toBe('"1.2.3"');
  });

  it.each(NAMES)("%s passes the compiler after Harden and says the same", (name) => {
    for (const seed of SEEDS) {
      const code = hardened.get(`seed${seed}/${name}`) ?? "";
      expect(complaints.get(`seed${seed}/${name}`) ?? [], code).toEqual([]);
      expect(said[`seed${seed}/${name}.js`], code).toBe(said[`input/${name}.js`]);
      const left = names(code);
      expect(
        (SHAPES[name]?.gone ?? []).filter((gone) => left.has(gone)),
        code,
      ).toEqual([]);
      expect(
        (SHAPES[name]?.stays ?? []).filter((stays) => !left.has(stays)),
        code,
      ).toEqual([]);
    }
  });

  it("every shape says the same with its strings encrypted", () => {
    const stops = NAMES.filter((name) => hardened.get(`strings/${name}`)?.startsWith("harden: "));
    expect(stops).toEqual(STOPS_WITH_STRINGS);
    const differs = NAMES.filter((name) => said[`strings/${name}.js`] !== said[`input/${name}.js`]);
    expect(differs.filter((name) => !stops.includes(name))).toEqual([]);
    expect(NAMES.filter((name) => hardened.get(`strings/${name}`)?.includes("__ar_d(")).length).toBeGreaterThan(20);
  });

  it("a string that TypeScript wants as a string stays one, and the string beside it is encrypted", () => {
    const code = [
      'import fs = require("node:fs");',
      'declare module "some-module" { export const inner: number; }',
      'interface Labels { "first-key": string; "method-key"(): number }',
      'type Loaded = typeof import("node:path");',
      'declare class Remote { "remote-key": string; "remote-method"(): void }',
      'abstract class Figure { abstract "area-of"(): number }',
      'export const out = [fs, "an ordinary text"];',
    ].join("\n");
    const file = harden({ "a.ts": code }, { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    expect(file?.stringsEncrypted).toBe(1);
    expect(file?.code).not.toContain("an ordinary text");
    for (const kept of [
      'import fs=require("node:fs")',
      'declare module"some-module"{',
      'interface Labels{"first-key":string;"method-key"():number;}',
      'typeof import("node:path")',
      'declare class Remote{"remote-key":string;"remote-method"():void;}',
      'abstract"area-of"():number;',
    ]) {
      expect(file?.code, kept).toContain(kept);
    }
  });

  // The review of slice 48b: in an ambient declaration TypeScript takes a literal and no expression (TS1254), and
  // Harden could not read its own output again. Nothing of a declaration runs: there is nothing to hide in it.
  it("a string in an ambient declaration stays one, and the string beside it is encrypted", () => {
    const code = [
      'declare const buildMode = "production";',
      'declare module "some-module" { export const kind = "inner text"; }',
      'declare global { const flavour = "vanilla"; }',
      'declare namespace Shop { const currency = "euro"; }',
      'declare class Remote { static readonly kind = "far away"; }',
      'export const out = "an ordinary text";',
    ].join("\n");
    const file = harden({ "a.ts": code }, { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    expect(file?.error).toBeUndefined();
    expect(file?.stringsEncrypted).toBe(1);
    expect(file?.code).not.toContain("an ordinary text");
    for (const kept of ['"production"', '"inner text"', '"vanilla"', '"euro"', '"far away"']) {
      expect(file?.code, kept).toContain(kept);
    }
    // Harden reads what it wrote, as a second run over the same folder does.
    const again = harden({ "a.ts": file?.code ?? "" }, { profile: "light", seed: 7 }).files[0];
    expect(again?.error).toBeUndefined();
    expect(again?.skipped).toBe(false);
  });

  // Slice 53a: TypeScript works out the value of a member of an enum when it compiles, and writes the way back from
  // the value to the name for one that it cannot. With a variable of the decoder in it, a const enum threw and an
  // ordinary one had one key more.
  it("a string anywhere in the value of a member of an enum stays one", () => {
    const code = [
      'const base = "/the shop";',
      `enum Route { Home = base + "/home page", Cart = ("/the cart" as string) + \`/all of it/\${base}/now\`, Size = "a text".length }`,
      'export const out = [Route.Home, "an ordinary text"];',
    ].join("\n");
    const file = harden({ "a.ts": code }, { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    for (const kept of ['"/home page"', '"/the cart"', "`/all of it/$", "/now`", '"a text"']) {
      expect(file?.code, kept).toContain(kept);
    }
    expect(file?.code).not.toContain("an ordinary text");
    expect(file?.stringsEncrypted).toBe(1);
  });

  it("what stands in a declared module keeps its name", () => {
    const code = `declare module "some-module" { const hidden: number; export const inner: number; } function localName(): number { return 1; }`;
    const file = harden({ "a.ts": code }, { profile: "light", seed: 7 }).files[0];
    expect(file?.code).toContain('declare module"some-module"{const hidden:number;export const inner:number;}');
    expect(file?.renamed).toBe(1);
  });

  // The review of slice 53a: the compiler follows a constant that the member reads, and from there further constants.
  it("so does the string of a constant that such a value reads", () => {
    const code = `const root = "/the shop"; const base = root + "/of it all"; const other = "an ordinary text"; const enum Route { Home = base } export const out = [Route.Home, other];`;
    const file = harden({ "a.ts": code }, { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    expect(file?.code).toMatch(/="\/the shop"/);
    expect(file?.code).toMatch(/\+"\/of it all"/);
    expect(file?.stringsEncrypted).toBe(1);
  });

  it("and no other: not one that is named like a member, nor one that may change; of two of one name, both", () => {
    const code = `const Home = "a first text"; let now = "a second text"; enum Route { Home = 1, Size = now.length } const a = "/the shop"; const b = "/far away"; const x = a; function far() { const x = b; return x; } enum Place { Shop = x } export const out = [Home, now, Route, Place, far()];`;
    const file = harden({ "a.ts": code }, { profile: "balanced", seed: 7, budget: { sizePct: 1e6, runPct: 1e6 } })
      .files[0];
    expect(file?.code).not.toMatch(/a first text|a second text/);
    expect(file?.code).toContain('"/the shop"');
    expect(file?.code).toContain('"/far away"');
    expect(file?.stringsEncrypted).toBe(2);
  });

  it("a file is printed the same a second time", () => {
    const ast = parseSource(
      `class Sub extends Base { constructor(protected override readonly size: number, override readonly name = 1) { super(); f((size += 2), ([name] = [3]), (a?.b)!.c); } }`,
      "a.ts",
    );
    const once = generateCode(ast);
    expect(once).toContain("protected override readonly size:number,override readonly name=1");
    expect(once).toContain("f(size+=2,([name]=[3]),(a?.b)!.c)");
    expect(generateCode(ast)).toBe(once);
  });

  // Slice 53a. In the bank above every set of files would add to the same global interface, so the text is asked here.
  it("an interface that adds to a global one keeps its name, and so does what the file has of that name", () => {
    const code = `class Settings { deep = 1; } function Window(): number { return 1; } declare global { interface Settings { extra: number } namespace Shop { interface Window { name: string } } } const localOne = [new Settings().deep, Window()]; export const out = localOne;`;
    const file = harden({ "a.ts": code }, { profile: "light", seed: 7 }).files[0];
    expect(file?.code).toContain("class Settings{deep=1;}function Window():number{");
    expect(file?.code).toContain(
      "declare global{interface Settings{extra:number;}namespace Shop{interface Window{name:string;}}}",
    );
    expect(file?.code).toContain("=[new Settings().deep,Window()];");
    expect(file?.code).not.toContain("localOne");
  });

  it("what an ordinary namespace keeps to itself changes its name", () => {
    const code = `namespace Shop { interface Hidden { n: number } function count(held: Hidden): number { return held.n; } export const two = count({ n: 2 }); } export const out = Shop.two;`;
    const file = harden({ "a.ts": code }, { profile: "light", seed: 7 }).files[0];
    expect(file?.code).not.toContain("count");
    expect(file?.code).toMatch(/function ([\w$]+)\([\w$]+:Hidden\):number\{/);
  });

  it("a property that overrides one says so with the word for who may see it", () => {
    const code = `class Base { constructor(protected readonly size: number) {} } class Sub extends Base { constructor(protected override readonly size: number) { super(size); } }`;
    const file = harden({ "a.ts": code }, { profile: "light", seed: 7 }).files[0];
    expect(file?.code).toContain("constructor(protected override readonly size:number)");
    expect(file?.code).toContain("constructor(protected readonly size:number)");
  });

  it("a declared variable of a classic script keeps its name too", () => {
    const code = `declare const buildVersion: string; function shownVersion(): string { const local = buildVersion; return local; }`;
    const file = harden({ "a.ts": code }, { profile: "light", seed: 7 }).files[0];
    expect(file?.code).toMatch(/declare const buildVersion:string;/);
    expect(file?.code).toMatch(/const ([\w$]+)=buildVersion;return \1;/);
  });
});
