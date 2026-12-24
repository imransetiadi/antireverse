// More TypeScript shapes for typescript.test.ts (slice 48a). The first part was written by the independent review of
// the slice, which found with it what the bank of the test did not have; the second part came out of its findings.
// Each is a module that exports `out`. Some import `./helper.js`, which the test writes beside them.

export const HELPER =
  "export class Config { size = 1; } export interface Shape { area: number } export const helperValue = 5; export default class Main { main = 1; } export namespace Parts { export interface Bolt { size: number } }";

export const REVIEW_SHAPES: Record<string, string> = {
  paramPropertyLikeLocal:
    "const items = [9, 9, 9]; class Basket { constructor(public items: number[]) {} count(): number { return this.items.length; } } export const out = [new Basket([1]).count(), items.length];",
  paramPropertyLikeFunction:
    'function label(): string { return "fn"; } class Tag { constructor(readonly label: string) {} } export const out = [new Tag("x").label, label()];',
  paramPropertyUsedInBody:
    "const total = 100; class Sum { doubled: number; constructor(private total: number) { this.doubled = total * 2; } read(): number { return this.total; } } export const out = [new Sum(2).doubled, new Sum(3).read(), total];",
  enumMemberLikeLocal:
    "const Small = 10; enum Size { Small = 1, Large = Small * 2 } export const out = [Size.Large, Small];",
  namespaceMergedLikeLocal:
    "const size = 10; namespace Shop { export const size = 2; } namespace Shop { export const twice = size * 2; } export const out = [Shop.twice, size];",
  namespaceLocalRead:
    "namespace Shop { const hidden = 3; export const size = 2; export function double(): number { return size * 2 + hidden; } } export const out = Shop.double();",
  classAndNamespace:
    "class Shop { static count = 1; } namespace Shop { export const size = 2; } export const out = Shop.size + Shop.count;",
  functionAndNamespace:
    "function helper(): number { return 1; } namespace helper { export const version = 2; } export const out = helper() + helper.version;",
  interfaceAndClass:
    "interface Basket { extra?: number } class Basket { items = 1; } const basket = new Basket(); basket.extra = 2; export const out = basket.items + (basket.extra ?? 0);",
  interfaceAndConst:
    "interface Point { x: number } const Point = { make(x: number): Point { return { x }; } }; const made: Point = Point.make(1); export const out = made.x;",
  constThenInterface:
    "const Point = { make(x: number): Point { return { x }; } }; interface Point { x: number } export const out = Point.make(1).x;",
  enumAndNamespace:
    'enum Color { Red, Green } namespace Color { export function parse(text: string): Color { return text === "red" ? Color.Red : Color.Green; } } export const out = Color.parse("red");',
  importEqualsLocal:
    "function helper(): number { return 1; } namespace helper { export const version = 2; } import alias = helper; export const out = alias.version + alias();",
  importEqualsQualified:
    "namespace Outer { export namespace Inner { export const size = 1; } } import Alias = Outer.Inner; export const out = Alias.size;",
  exportImportEquals:
    "namespace Outer { export namespace Inner { export const size = 1; } } namespace Api { export import Deep = Outer.Inner; } export const out = Api.Deep.size;",
  exportImportEqualsTop:
    "namespace Outer { export namespace Inner { export const size = 1; } } export import Alias = Outer.Inner; export const out = Alias.size;",
  returnTypeofBodyLocal:
    "const defaults = { size: 1 }; function make(): typeof defaults { const defaults = { size: 2, more: 3 }; return defaults; } export const out = make().size;",
  returnTypeBodyClass:
    "class Basket { items = 1; } function make(): Basket { class Basket { items = 2; other = 3; } return new Basket(); } export const out = make().items;",
  importType:
    'import type { Config } from "./helper.js"; import { helperValue } from "./helper.js"; function sizeOf(config: Config): number { return config.size + helperValue; } export const out = sizeOf({ size: 2 });',
  importInlineType:
    'import { type Shape, type Config as Settings, helperValue } from "./helper.js"; const shape: Shape = { area: helperValue }; const settings: Settings = { size: 1 }; export const out = shape.area + settings.size;',
  importDefaultType:
    'import type Main from "./helper.js"; const held: Main = { main: 3 }; export const out = held.main;',
  importTypeQualifier:
    'class Config { other = 2; } let fromHelper: import("./helper.js").Config | undefined; fromHelper = undefined; export const out = [new Config().other, fromHelper];',
  importNamespaceType:
    'import type * as Helper from "./helper.js"; const config: Helper.Config = { size: 4 }; export const out = config.size;',
  exportInlineType:
    "interface Hidden { deep: number } class Shown { deep = 1; } export { type Hidden, Shown }; export const out = new Shown().deep;",
  classGenericDefault:
    "class Line { quantity = 2; } class Box<Item = Line> { held?: Item; } const box = new Box(); export const out = typeof box.held;",
  staticBlockTyped:
    "class Registry { static items: Registry[] = []; static { const first: Registry = new Registry(); Registry.items.push(first); } } export const out = Registry.items.length;",
  privateTyped:
    "class Counter { #count: number = 0; bump(other?: Counter): number { return ++this.#count + (other ? other.#count : 0); } } export const out = new Counter().bump(new Counter());",
  classExprTyped:
    "const Maker = class Inner { static make(): Inner { return new Inner(); } same(other: Inner): boolean { return other instanceof Inner; } }; export const out = Maker.make().same(new Maker());",
  overrideAndProtected:
    "class Base { protected value = 1; read(): number { return this.value; } } class Derived extends Base { override read(): number { return super.read() + 1; } } export const out = new Derived().read();",
  indexSignatureClass:
    'const key = "kk"; class Bag { [key: string]: number; } const bag = new Bag(); bag[key] = 2; export const out = bag.kk;',
  getterSetterTyped:
    "let store = 1; class Holder { get store(): typeof store { return store; } set store(value: typeof store) { store = value; } } const holder = new Holder(); holder.store = 5; export const out = [holder.store, store];",
  optionalMethodSignature:
    "function add(first: number): number { return first + 1; } interface Calc { add?(first: number): number; readonly sub: (first: number) => number } const calc: Calc = { add, sub: add }; export const out = calc.add?.(1);",
  callSignature:
    "const value = 2; interface Doubler { (value: number): number; new?(value: number): Doubler; readonly [value: string]: unknown } const doubler = ((input: number) => input * value) as Doubler; export const out = doubler(2);",
  enumInitializer:
    "const base = 2; enum Size { Small = base, Large = base * 2 } function pick(size: Size): number { return size; } export const out = pick(Size.Large);",
  enumStringKeys:
    'const Free = "local"; enum Tier { Free = "free", "pro-plan" = "pro" } export const out = [Tier.Free, Tier["pro-plan"], Free];',
  namespaceNested:
    "namespace Outer { export namespace Inner { export const deep = 1; export type Deep = typeof deep; } export const shallow: Inner.Deep = Inner.deep; } export const out = Outer.shallow;",
  namespaceClass:
    "namespace Shapes { export class Square { side = 2; area(): number { return this.side ** 2; } } export function make(): Square { return new Square(); } } const square: Shapes.Square = Shapes.make(); export const out = square.area();",
  namespaceUnexportedType:
    "namespace Shop { class Hidden { depth = 1; } export function make(): number { const hidden: Hidden = new Hidden(); return hidden.depth; } } export const out = Shop.make();",
  typeArgOfCall:
    "class Line { quantity = 2; } function make<Kind>(build: () => Kind): Kind { return build(); } const line = make<Line>(() => new Line()); export const out = line.quantity;",
  typeArgOfTag:
    "class Line { quantity = 2; } function tag<Kind>(strings: TemplateStringsArray, ...rest: Kind[]): number { return strings.length + rest.length; } export const out = tag<Line>`a$" +
    "{new Line()}b`;",
  typeArgOfNew:
    "class Line { quantity = 2; } const lines = new Set<Line>([new Line()]); const sizes = new Array<typeof lines>(); export const out = lines.size + sizes.length;",
  instantiationExpression:
    "class Line { quantity = 2; } function make<Kind>(value: Kind): Kind[] { return [value]; } const makeLines = make<Line>; export const out = makeLines(new Line()).length;",
  typeAliasTypeof:
    'const defaults = { size: 1 }; type Defaults = typeof defaults; type Keys = keyof Defaults; const key: Keys = "size"; const copy: Defaults = { ...defaults }; export const out = copy[key];',
  conditionalInfer:
    "class Item { cost = 1; } type Unwrap<Value> = Value extends Array<infer Item> ? Item : Value; const unwrapped: Unwrap<Item[]> = new Item(); export const out = unwrapped.cost;",
  mappedOverLocal:
    "const sizes = { small: 1, large: 2 }; type Doubled = { [Key in keyof typeof sizes]: (typeof sizes)[Key] }; const doubled: Doubled = { small: 2, large: 4 }; export const out = doubled.large;",
  typeofClassMember:
    "class Shop { static readonly sizes = [1, 2] as const; } type Size = (typeof Shop.sizes)[number]; const size: Size = 2; export const out = size;",
  genericConstraintTypeof:
    "const shape = { area: 1 }; function scale<Kind extends typeof shape>(value: Kind, factor: number): number { return value.area * factor; } export const out = scale(shape, 3);",
  satisfiesTypeof:
    "const shape = { area: 1 }; const other = { area: 2 } satisfies typeof shape; export const out = other.area;",
  asTypeofParam:
    "function widen(value: { area: number }, other: unknown): number { return (other as typeof value).area + value.area; } export const out = widen({ area: 1 }, { area: 2 });",
  typePredicateOnDestructured:
    'function hasArea(shape: unknown): shape is { area: number } { return typeof shape === "object" && shape !== null && "area" in shape; } const shape: unknown = { area: 2 }; export const out = hasArea(shape) ? shape.area : 0;',
  functionTypeThis:
    "class Line { quantity = 2; } let reader: (this: Line, extra: number) => number = function (this: Line, extra: number): number { return this.quantity + extra; }; export const out = reader.call(new Line(), 1);",
  objectMethodThis:
    "class Line { quantity = 2; } const tools = { read(this: Line, extra: number): number { return this.quantity + extra; } }; export const out = tools.read.call(new Line(), 1);",
  namedTupleLikeLocal:
    'const first = 1; type Pair = [first: number, second: string]; const pair: Pair = [first, "x"]; let other: [first: number, rest?: string] = [first]; export const out = pair[0] + other[0];',
  labelledBreakTyped:
    "function find(rows: number[][]): number { let found: number = -1; rows: for (const row of rows) { for (const cell of row) { if (cell > 1) { found = cell; break rows; } } } return found; } export const out = find([[1], [2, 3]]);",
  localTypeofChain:
    "function build(): number { const first = { size: 1 }; const second: typeof first = { size: 2 }; const third: Array<typeof second> = [first, second]; return third.length; } export const out = build();",
  arrowGenericDefault:
    'class Line { quantity = 2; } const pick = <Kind extends Line = Line>(kind: Kind): Kind["quantity"] => kind.quantity; export const out = pick(new Line());',
  abstractProperty:
    "const area = 5; abstract class Shape { abstract area: number; abstract get edges(): number; describe(): number { return this.area + this.edges + area; } } class Square extends Shape { area = 4; get edges(): number { return 4; } } export const out = new Square().describe();",
  declareFieldLikeLocal:
    "const size = 5; class Shop { declare size: number; constructor() { this.size = size; } } export const out = new Shop().size;",
  functionOverloadLikeLocal:
    'const value = 3; function read(value: string): string; function read(value: number): number; function read(input: string | number): string | number { return typeof input === "number" ? input + value : input; } export const out = read(1);',
  usingDeclaredFunctionAndLocal:
    'declare function outsideCall(value: number): number; const value = 2; export const out = typeof outsideCall === "function" ? outsideCall(value) : value;',
  definiteAndNonNull:
    "let later!: { size: number }; function fill(): void { later = { size: 2 }; } fill(); const again = later!.size; export const out = again;",
  constAssertionObject:
    'const routes = { home: "/", shop: "/shop" } as const; type Route = (typeof routes)[keyof typeof routes]; function go(route: Route): Route { return route; } export const out = go(routes.shop);',
  genericClassStatic:
    "class Store<State> { static create<State>(initial: State): Store<State> { return new Store(initial); } constructor(readonly state: State) {} } export const out = Store.create(3).state;",
  typeOnlyNamespaceLikeLocal:
    'const Shapes = 4; namespace Types { export type Id = string; } const id: Types.Id = "x"; export const out = [id, Shapes];',
  unionOfClasses:
    "class Cat { meow = 1; } class Dog { bark = 2; } type Pet = Cat | Dog; function sound(pet: Pet): number { return pet instanceof Cat ? pet.meow : pet.bark; } export const out = sound(new Dog());",
  optionalChainNonNull:
    "interface Tree { child?: Tree; depth: number } const tree: Tree = { depth: 1, child: { depth: 2 } }; export const out = tree.child!.depth + (tree.child?.child?.depth ?? 0);",
  thisTypeFluent:
    "class Chain { steps = 0; next(): this { this.steps++; return this; } } export const out = new Chain().next().next().steps;",
  symbolKeyed:
    'const marker: unique symbol = Symbol("m"); interface Marked { [marker]: number } const marked: Marked = { [marker]: 3 }; export const out = marked[marker];',
  functionPropertyAssign:
    "function counter(): number { return ++counter.calls; } counter.calls = 0; counter(); export const out = counter();",
  importEqualsFunctionNs:
    "function helper(): number { return 1; } namespace helper { export function version(): number { return 2; } } import alias = helper; export const out = alias.version() + alias();",
  importEqualsClassNs:
    "class Shop { static count = 1; } namespace Shop { export function size(): number { return 2; } } import Store = Shop; export const out = Store.size() + Store.count;",
  importEqualsInNamespace:
    "function helper(): number { return 1; } namespace helper { export function version(): number { return 2; } } namespace Api { export import tool = helper; } export const out = Api.tool.version();",
  paramPropertyInFactory:
    'function makeUser(name: string): string { class User { constructor(public name: string) {} } return new User(name + "!").name; } export const out = makeUser("bob");',
  paramPropertyDefault:
    'const size = 3; class Box { constructor(public size: number = 1, protected readonly label = "box") {} read(): string { return this.label + this.size; } } export const out = [new Box().read(), size];',
  paramPropertyLikeClassBelow:
    "class Engine { power = 1; } class Car { constructor(public Engine: Engine) {} } export const out = new Car(new Engine()).Engine.power;",
  typeAliasShadowsValue:
    "const Shape = { area: 1 }; function build(): number { type Shape = { side: number }; const made: Shape = { side: 2 }; return made.side + Shape.area; } export const out = build();",
  asObjectTypeLikeLocal:
    "const price = 2; const raw: unknown = { price: 3 }; const typed = raw as { price: number; total?(price: number): number }; export const out = typed.price + price;",
  typeAliasMethodLikeLocal:
    "function add(first: number): number { return first + 1; } type Calc = { add(first: number): number; get add2(): number; set add2(add: number) }; const calc = { add, add2: 1 } as Calc; export const out = calc.add(1);",
  enumInsideFunctionLikeOuter:
    'const Mode = "outer"; function pick(): number { enum Mode { Dark = 1, Light } return Mode.Light; } export const out = [pick(), Mode];',
  enumMemberComputedFromMember:
    "const Kilo = 0; enum Unit { Kilo = 1000, Mega = Kilo * Kilo } export const out = [Unit.Mega, Kilo];",
  namespaceReadsOwnExportAcrossBlocks:
    "function size(): number { return 10; } namespace Shop { export function size(): number { return 2; } } namespace Shop { export const twice = size() * 2; } export const out = [Shop.twice, size()];",
  namespaceLikeLocalInside:
    "const inner = 5; namespace Shop { export const inner = 2; export const twice = inner * 2; } export const out = [Shop.twice, inner];",
  genericParamLikeValueTypeof:
    "const Item = { cost: 1 }; function first<Item>(list: Item[]): Item | undefined { return list[0]; } export const out = [first([2]), Item.cost];",
  interfaceGenericLikeClass:
    "class Item { cost = 1; } interface Box<Item> { held: Item } const box: Box<number> = { held: 2 }; export const out = box.held + new Item().cost;",
  classGenericLikeOuterClass:
    "class Item { cost = 1; } class Box<Item> { constructor(readonly held: Item) {} } export const out = [new Box(2).held, new Item().cost];",
  constructorOverloads:
    "const width = 2; class Rect { constructor(width: number); constructor(width: number, height: number); constructor(readonly width: number, readonly height: number = width) {} } export const out = [new Rect(1).height, width];",
  declareFunctionOverloadsLikeLocal:
    "const input = 1; function read(input: string): string; function read(input: number): number; function read(input: string | number): string | number { return input; } export const out = [read(2), input];",
  typeQueryOfShadowedParam:
    "const config = { size: 1 }; function resize(config: { size: number; extra: number }, next: Partial<typeof config>): number { return { ...config, ...next }.extra; } export const out = resize({ size: 1, extra: 2 }, { extra: 3 });",
  arrowParamTypeofEarlier:
    "const scale = (shape: { area: number }, factor: typeof shape.area, check: (other: typeof shape) => boolean = () => true): number => (check(shape) ? shape.area * factor : 0); export const out = scale({ area: 2 }, 3);",
  localClassInAnnotationOfClosure:
    "function build(): number { class Local { deep = 1; } const make = (): Local => new Local(); const read = (local: Local): number => local.deep; return read(make()); } export const out = build();",
  catchAndTypes:
    'class Failure extends Error { code = 7; } function risky(): number { try { throw new Failure("x"); } catch (error: unknown) { const failure = error as Failure; return failure.code; } } export const out = risky();',
  staticAndInstanceTypeof:
    'class Shop { static defaults = { size: 1 }; size: (typeof Shop)["defaults"]["size"] = Shop.defaults.size; } export const out = new Shop().size;',
  abstractWithParamProps:
    "abstract class Shape { constructor(protected readonly sides: number) {} abstract area(): number; describe(): number { return this.sides + this.area(); } } const sides = 9; class Square extends Shape { constructor(private side: number) { super(4); } area(): number { return this.side ** 2; } } export const out = [new Square(2).describe(), sides];",
  exportedParamProps:
    'const label = "outer"; export class Tag { constructor(readonly label: string) {} } export const out = [new Tag("x").label, label];',
  objectTypeGetterLikeLocal:
    "const size = 3; const sized: { get size(): number; set size(size: number) } = { size }; export const out = sized.size;",
  indexedAccessLikeLocal:
    'const items = [1, 2]; interface Basket { items: string[] } const first: Basket["items"][number] = "a"; export const out = [first, items.length];',
  qualifiedLikeLocal:
    "const Inner = 1; namespace Outer { export interface Inner { deep: number } export const Inner = 2; } const held: Outer.Inner = { deep: 3 }; export const out = [held.deep, Inner, Outer.Inner];",
  functionTypeWithThisAndLocal:
    "class Line { quantity = 2; } const extra = 5; type Reader = (this: Line, extra: number) => number; const reader: Reader = function (this: Line, more: number): number { return this.quantity + more + extra; }; export const out = reader.call(new Line(), 1);",
  typePredicateInInterface:
    'const value = 1; interface Guard { check(value: unknown): value is string; (value: unknown): value is number } const guard = { check: (input: unknown): input is string => typeof input === "string" }; export const out = [guard.check("x"), value];',
  definiteClassField:
    "const value = 2; class Holder { value!: number; other?: typeof value; fill(): this { this.value = value; return this; } } export const out = new Holder().fill().value;",
  enumAsConstObjectKey:
    'enum Tier { Free, Pro } const Free = "x"; const names: Record<Tier, string> = { [Tier.Free]: Free, [Tier.Pro]: "pro" }; export const out = names[Tier.Free];',
  labelNamedLikeType:
    "class Rows { list = [1, 2]; } function count(rows: Rows): number { let seen = 0; Rows: for (const row of rows.list) { seen += row; if (seen > 1) break Rows; } return seen; } export const out = count(new Rows());",
  fnTypeDestructured:
    "const first = 1; let handler: ({ first, second }: { first: number; second: number }) => number = (pair) => pair.first + pair.second; export const out = handler({ first, second: 2 });",
  fnTypeDestructuredInInterface:
    'const label = "x"; interface Props { onSelect: ({ label, size }: { label: string; size: number }) => string; pick([label]: string[]): string } const props: Props = { onSelect: (item) => item.label + label, pick: (list) => list[0] ?? label }; export const out = props.onSelect({ label: "a", size: 1 });',
  fnTypeDestructuredArray:
    "const head = 1; const take: ([head, ...tail]: number[]) => number = (list) => (list[0] ?? 0) + head; export const out = take([2, 3]);",
  fnTypeDestructuredAlias:
    "const first = 1; type Handler = ({ first, second }: { first: number; second: number }) => number; const handler: Handler = (pair) => pair.first + pair.second; export const out = handler({ first, second: 2 });",
  fnTypeDestructuredParam:
    "const first = 1; function run(handler: ({ first }: { first: number }) => number): number { return handler({ first }); } export const out = run((pair) => pair.first + 1);",
  computedMethodSignature:
    'const marker: unique symbol = Symbol("m"); interface Marked { [marker](): number } const marked: Marked = { [marker]: () => 3 }; export const out = marked[marker]();',
  computedMethodInAnnotation:
    'const marker: unique symbol = Symbol("m"); const marked: { [marker](): number } = { [marker]: () => 3 }; export const out = marked[marker]();',
  qualifiedInAnnotationLikeLocal:
    "const Inner = 1; namespace Outer { export interface Inner { deep: number } } const held: Outer.Inner = { deep: 3 }; function read(value: Outer.Inner): number { return value.deep + Inner; } export const out = read(held);",
  enumInNamespaceLikeLocal:
    'const Color = "x"; namespace Theme { export enum Color { Red = 1, Green } } const picked: Theme.Color = Theme.Color.Green; export const out = [picked, Color];',
  nestedNamespaceLikeLocal:
    "const Inner = 1; namespace Outer { export namespace Inner { export function deep(): number { return 2; } } } export const out = [Outer.Inner.deep(), Inner];",
  typeAliasInNamespaceLikeLocal:
    'const Size = 1; namespace Shop { export type Size = "small" | "large"; } const size: Shop.Size = "small"; function pick(size: Shop.Size): string { return size + Size; } export const out = pick(size);',
  interfaceInNamespaceLikeLocal:
    "function Options(): number { return 1; } namespace Api { export interface Options { depth: number } } function read(options: Api.Options): number { return options.depth + Options(); } export const out = read({ depth: 2 });",
  typeArgQualifiedLikeLocal:
    "const Entry = 1; namespace Store { export interface Entry { cost: number } } const entries: Array<Store.Entry> = [{ cost: 2 }]; const byName = new Map<string, Store.Entry>(); export const out = [entries.length + byName.size, Entry];",
  shortNames:
    "class Li { q = 2; } const ab = new Li(); function fn(x: Li, yy: typeof ab): number { const longer: Li = x; return longer.q + yy.q; } export const out = fn(ab, ab);",
};

/** Slice 53a: found by the two reviews before 0.3.1. */
export const LAST_REVIEW_SHAPES: Record<string, string> = {
  enumStringMember:
    'const Small = 10; enum Size { "Small" = 1, Large = Small * 2 } export const out = [Size.Large, Small];',
  enumValueInParts:
    'const base = "/shop"; enum Route { Home = base + "/home", Cart = ("/the" + "/cart") } export const out = [Object.keys(Route), Object.values(Route)];',
  enumValueOfTemplate: `const base = "/shop"; enum Route { Home = \`\${base}/home/page\`, Cart = \`/cart\` } export const out = [Object.keys(Route), Object.values(Route)];`,
  constEnumValueInParts:
    'const enum Route { Base = "/shop", Home = Base + "/home" } export const out = [Route.Home, "an ordinary text"];',
  enumValueOfConstant:
    'const base = "/a-shop"; enum Route { Home = base, Cart = 2 } export const out = [Object.keys(Route), Object.values(Route)];',
  enumValueOfConstants: `const root = "/a-shop"; const base = \`\${root}/of/more\`; enum Route { Home = base } export const out = [Object.keys(Route), Object.values(Route)];`,
  constEnumValueOfConstant:
    'const base = "/a-shop"; const enum Route { Home = base + "/home" } export const out = [Route.Home, base];',
  nonNullChain:
    'function read(box?: { inner: { n: number } }): unknown { try { return (box?.inner)!.n; } catch { return "throws"; } } export const out = [read({ inner: { n: 1 } }), read()];',
  nonNullChainInBrackets:
    'function read(box?: { inner: number[] }): unknown { try { return (box?.inner)!![0]; } catch { return "throws"; } } export const out = [read({ inner: [1] }), read()];',
  nonNullChainCalled:
    'function read(box?: { inner(): number }): unknown { try { return (box?.inner)!(); } catch { return "throws"; } } export const out = [read({ inner: () => 1 }), read()];',
  nonNullChainOfCall:
    'function read(box?: { inner(): { n: number } }): unknown { try { return (box?.inner())!.n; } catch { return "throws"; } } export const out = [read({ inner: () => ({ n: 1 }) }), read()];',
  nonNullInChain:
    "function read(box?: { inner?: { n: number } }): unknown { return box?.inner!.n; } export const out = [read({ inner: { n: 1 } }), read()];",
  switchOnAny:
    'function pick(kind: string, list: string[]): string { switch (list.some((item) => item === kind)) { case true: { return "found"; } default: const kind: string = "none"; return kind; } } export const out = [pick("a", ["a"]), pick("a", [])];',
  evalAsAny:
    'export function read(): unknown { const hidden = 42; const shown = (eval as any)("hidden"); return [shown, hidden]; } export const out = read();',
  evalNotNull:
    'export function read(): unknown { const hidden = 42; const shown = eval!("hidden"); return [shown, hidden]; } export const out = read();',
  evalSatisfies:
    'export function read(): unknown { const hidden = 42; const shown = (eval satisfies (text: string) => any)("hidden"); return [shown, hidden]; } export const out = read();',
  evalOfType:
    'export function read(): unknown { const hidden = 42; const shown = (<any>eval)("hidden"); return [shown, hidden]; } export const out = read();',
  declaredModuleLikeClass:
    'import type { Shape as Area } from "./helper.js"; class Shape { deep = 1; } declare module "./helper.js" { interface Shape { extra?: number } } const held: Area = { area: 1, extra: 2 }; export const out = [held.extra, new Shape().deep];',
  typeofPatternOfType:
    'const size = 3; const read: ({ size }: { size: string }) => typeof size = (box) => box.size; export const out = [read({ size: "a" }), size];',
  typeofListOfType:
    'const head = 3; const read: ([head]: [string]) => typeof head = (box) => box[0]; export const out = [read(["a"]), head];',
  typeofRestOfType:
    'const list = 3; const read: (...list: string[]) => typeof list = (...box) => box; export const out = [read("a"), list];',
  typeofPatternOfMethod:
    'const size = 3; interface Box { pick({ size }: { size: string }): typeof size } const box: Box = { pick: (from) => from.size }; export const out = [box.pick({ size: "a" }), size];',
  typeofPatternOfNew:
    'const size = 3; class Made { held: string; constructor(from: { size: string }) { this.held = from.size; } } const make: new ({ size }: { size: string }) => { held: typeof size } = Made; export const out = [new make({ size: "b" }).held, size];',
  typeofPatternOfNewSignature:
    'const size = 3; class Made { held: string; constructor(from: { size: string }) { this.held = from.size; } } interface Maker { new ({ size }: { size: string }): { held: typeof size } } const make: Maker = Made; export const out = [new make({ size: "b" }).held, size];',
  typeofPatternOfAbstract:
    'const size = 3; abstract class Box { abstract pick({ size }: { size: string }): typeof size; } class Made extends Box { pick(from: { size: string }): string { return from.size; } } const box: Box = new Made(); const shown: string = box.pick({ size: "a" }); export const out = [shown, size];',
  typeofPatternOfCall:
    'const size = 3; type Read = { ({ size }: { size: string }): typeof size }; const read: Read = (box) => box.size; export const out = [read({ size: "a" }), size];',
  typeofPatternOfOverload:
    'const size = 3; function read({ size }: { size: string }): typeof size; function read(box: { size: string }): string { return box.size; } export const out = [read({ size: "a" }), size];',
  overrideProperty:
    "class Base { constructor(protected readonly size: number, readonly name: number) {} } class Sub extends Base { constructor(protected override readonly size: number, override readonly name = 1) { super(size, name); } read(): number { return this.size + this.name; } } export const out = new Sub(2).read();",
  namespaceNameLikeLocal:
    "namespace Shop { export interface Size { n: number } } function read(): number { const Shop = 5; const held: Shop.Size = { n: Shop }; return held.n; } export const out = read();",
};

export const AFTER_REVIEW_SHAPES: Record<string, string> = {
  typeNamedLikeInnerValue:
    "interface Point { x: number } function make(): number { const Point = 5; const made: Point = { x: Point }; return made.x; } export const out = make();",
  aliasNamedLikeInnerValue:
    "type Size = number; function make(): number { const Size = 5; const made: Size = Size + 1; return made; } export const out = make();",
  typeNamedLikeParam:
    "interface Point { x: number } function read(Point: number, held: Point): number { return held.x + Point; } export const out = read(1, { x: 2 });",
  typeParamLikeInnerValue:
    "function first<Item>(list: Item[]): unknown[] { const Item = 1; const head: Item | undefined = list[0]; return [head, Item]; } export const out = first([5]);",
  interfaceLikeOuterFunction:
    "function Options(): number { return 1; } interface Options { depth: number } function read(options: Options): number { return options.depth + Options(); } export const out = read({ depth: 2 });",
  interfaceInFunctionLikeOuterValue:
    "const Point = 5; function make(): number { interface Point { x: number } const made: Point = { x: Point }; return made.x; } export const out = make();",
  classInBlockLikeOuterType:
    "type Shape = { side: number }; function make(shape: Shape): number { { class Shape { deep = 1; } const inner: Shape = new Shape(); return inner.deep + shape.side; } } export const out = make({ side: 2 });",
  enumLikeInnerValue:
    "enum Mode { Dark, Light } function pick(mode: Mode): number { const Mode = 7; const held: Mode = mode; return held + Mode; } export const out = pick(1);",
  returnTypeofBodyVar:
    "const config = { size: 1 }; function make(): typeof config { var config = { size: 2 }; return config; } export const out = make().size;",
  parameterTypeBodyClass:
    "class Basket { items = 1; } function count(basket: Basket): number { class Basket { other = 3; } return basket.items + new Basket().other; } export const out = count(new Basket());",
  methodReturnTypeBodyClass:
    "class Basket { items = 1; } class Shop { make(): Basket { class Basket { items = 2; other = 3; } return new Basket(); } } const arrow = (): Basket => { class Basket { items = 4; } return new Basket(); }; export const out = [new Shop().make().items, arrow().items, new Basket().items];",
  predicateWithBodyVar:
    'function isText(value: unknown): value is string { var checked = typeof value === "string"; return checked; } function named(): typeof named { var inner = named; return inner; } export const out = [isText("a"), typeof named()];',
  restPatternDefaultTyped:
    "var outer = 1; function take(...[first = outer]: number[]): number { var outer = 2; return first + outer; } export const out = take();",
  enumInNamespaceNotExported:
    'const Mode = "outer"; namespace Theme { enum Mode { Dark = 1, Light } export const light = Mode.Light; } export const out = [Theme.light, Mode];',
  qualifiedRightLikeLocal:
    "const deep = 1; const size = 2; const config = { deep: { size: 3 } }; let held: typeof config.deep.size = 4; held += deep + size; export const out = held;",
  parameterPropertyWithLocalOfBody:
    "class Sum { constructor(private total: number, extra: number) { const local = total + extra; this.total = local; } read(): number { return this.total; } } export const out = new Sum(1, 2).read();",
  enumMemberLikeParameter:
    "enum Size { Small = 1, Large = Small * 2 } function grow(Small: number, Large: number): number { return Small + Large + Size.Large; } export const out = grow(1, 2);",
  // What the compiler sees from the signature of a function (D-350): one shape for each row of the table.
  signatureTypeofBodyConstFromResult:
    "const config = { size: 1 }; function make(): typeof config { const config = { size: 2, more: 3 }; return config; } export const out = [make().more, config.size];",
  signatureTypeofBodyLetFromArrowResult:
    "const config = { size: 1 }; const make = (): typeof config => { let config = { size: 2, more: 3 }; return config; }; export const out = [make().more, config.size];",
  signatureTypeofBodyLetFromGetter:
    "const config = { size: 1 }; class Shop { get made(): typeof config { let config = { size: 2, more: 3 }; return config; } } export const out = [new Shop().made.more, config.size];",
  signatureTypeofBodyConstFromParameter:
    "const config = { size: 1 }; function take(given: typeof config): number { const config = { size: 2, more: 3 }; return given.size + config.more; } export const out = take(config);",
  signatureTypeofBodyVarFromParameter:
    "const config = { size: 1 }; function take(given: typeof config): number { var config = { size: 2, more: 3 }; return given.size + config.more; } export const out = take(config);",
  signatureTypeofBodyVarFromMethodResult:
    "const config = { size: 1 }; class Shop { make(): typeof config { var config = { size: 2 }; return config; } } export const out = [new Shop().make().size, config.size];",
  signatureTypeofBodyFunctionFromResult:
    "const config = { size: 1 }; function make(): typeof config { function config(): number { return 7; } return config; } export const out = [make()(), config.size];",
  signatureTypeofBodyFunctionFromParameter:
    "const config = { size: 1 }; function take(given: typeof config): number { function config(): number { return 7; } return given() + config(); } export const out = [take(() => 2), config.size];",
  signatureTypeofBodyClassFromResult:
    "const Kind = { size: 1 }; function make(): typeof Kind { class Kind { static more = 3; } return { size: Kind.more }; } export const out = [make().size, Kind.size];",
  signatureTypeofBodyClassFromParameter:
    "const Kind = { size: 1 }; function take(given: typeof Kind): number { class Kind { static more = 3; } return given.size + Kind.more; } export const out = take(Kind);",
  signatureTypeofParameter:
    "const config = { size: 1 }; function take(config: { more: number }, given: typeof config): typeof config { return { more: given.more + config.more }; } export const out = [take({ more: 1 }, { more: 2 }).more, config.size];",
  signatureTypeofParameterFromGeneric:
    "const given = { size: 1 }; function take<Held extends { part: typeof given }>(given: { more: number }, held: Held): number { return held.part.size + given.more; } export const out = take({ more: 1 }, { part: given });",
  signatureTypeofBodyConstFromGeneric:
    "const config = { size: 1 }; function take<Held extends { part: typeof config }>(held: Held): number { const config = { more: 3 }; return held.part.more + config.more; } export const out = [take({ part: { more: 4 } }), config.size];",
  signatureTypeofOwnName:
    "const config = { size: 1 }; const make = function config(): typeof config { return config; }; export const out = [typeof make(), config.size];",
  signatureTypeofInDefaultOfParameter:
    "const config = { size: 1 }; function take(run = (given: typeof config): number => given.size): number { const config = { more: 3 }; return run({ size: config.more }); } export const out = [take(), config.size];",
  signatureTypeofInBodyOfDefault:
    "const config = { size: 1 }; function take(run = (): number => { const held: typeof config = { size: 5 }; return held.size; }): number { var config = { more: 3 }; return run() + config.more; } export const out = [take(), config.size];",
  signatureTypeBodyClassAndGlobal:
    "function stamp(): Date { class Date { made = 1; } return new globalThis.Date(new Date().made); } export const out = stamp().getTime();",
  signatureTypeGlobalAndPairInBody:
    "function stamp(): Date { type Date = number; const Date: Date = 5; return new globalThis.Date(Date); } export const out = stamp().getTime();",
  signatureQualifiedGlobalAndPairInBody:
    'function build(): Intl.NumberFormat { type Intl = number; const Intl: Intl = 5; return new globalThis.Intl.NumberFormat("en", { minimumIntegerDigits: Intl }); } export const out = build().format(7);',
  paramPropertyWithDefaultLikeLocal:
    "const total = 100; class Sum { doubled: number; constructor(public total: number = 2) { this.doubled = total * 2; } } export const out = [new Sum().doubled, new Sum(3).total, total];",
  // A name read as a type (D-348): it stays unless one class or one import is all that the file declares under it.
  typeIsOneClass:
    "class Basket { items = 2; } function count(basket: Basket): number { const held: Basket = basket; return held.items; } export const out = count(new Basket());",
  typeIsGlobalAndLocalValue:
    "function stamp(Date: number): number { const made: Date = new globalThis.Date(Date); return made.getTime(); } export const out = stamp(5);",
  typeIsClassAndInnerValue:
    "class Point { x = 1; } function make(): number { const Point = 5; const made: Point = { x: Point }; return made.x; } export const out = [make(), new Point().x];",
  typeIsEnumInNamespaceLeft:
    'const Theme = "outer"; namespace Theme2 { export enum Mode { Dark = 1 } } function pick(Theme2: number, mode: Theme2.Mode): number { return Theme2 + mode; } export const out = [pick(1, Theme2.Mode.Dark), Theme];',
  typeImplementedLikeInnerValue:
    "interface Shape { area: number } function make(): number { const Shape = 4; class Square implements Shape { area = Shape; } return new Square().area; } export const out = make();",
  importTypeDeepQualifier:
    'const Parts = 3; let bolt: import("./helper.js").Parts.Bolt | undefined; bolt = undefined; export const out = [Parts, bolt];',
  dottedNamespaceReadAcrossBlocks:
    "const Parts = { bolt: 9 }; namespace Shop.Parts { export const bolt = 2; } namespace Shop { export const again = Parts.bolt; } export const out = [Shop.again, Parts.bolt];",
  typeBesideItsValue:
    'const Tier = { Free: 0, Pro: 1 } as const; type Tier = (typeof Tier)[keyof typeof Tier]; function label(tier: Tier): string { return tier === Tier.Pro ? "pro" : "free"; } export const out = label(Tier.Free);',
  typeBesideItsValueAndOneInside:
    'const Tier = { Free: 0 } as const; type Tier = number; function label(tier: Tier): string { interface Tier { deep: string } const held: Tier = { deep: "in" }; return held.deep + tier; } export const out = label(Tier.Free);',
  typeBesideItsValueAndValueInside:
    "const Tier = { Free: 0 } as const; type Tier = number; function label(): number { const Tier = 5; const held: Tier = Tier + 1; return held; } export const out = [label(), Tier.Free];",
  typeImplementedQualifiedLikeInnerValue:
    "namespace Api { export interface Shape { area: number } } function make(): number { const Api = 4; class Square implements Api.Shape { area = Api; } return new Square().area; } export const out = make();",
  typeExtendedLikeInnerValue:
    "interface Shape { area: number } function make(): number { const Shape = 4; interface Square extends Shape { side: number } const held: Square = { area: Shape, side: 2 }; return held.area + held.side; } export const out = make();",
  typeAboveItsValue:
    "type Tier = number; function label(tier: Tier): string { const Tier = { Free: 0 } as const; const held: Tier = Tier.Free + tier; return String(held); } export const out = label(1);",
  twoClassesAndATypeBetween:
    "class Line { quantity = 2; } function make(): number { interface Line { other: number } const held: Line = { other: 1 }; class Inner { read(): number { class Line { deep = 3; } const deep: Line = new Line(); return deep.deep; } } return held.other + new Inner().read(); } const top: Line = new Line(); export const out = make() + top.quantity;",
  importEqualsUnqualifiedOfLocal:
    "function Tools(): number { return 2; } namespace Tools { export const one = 1; } import kit = Tools; export const out = [kit.one, kit()];",
  namespaceExportLikeParameter:
    "namespace Shop { export const size = 2; export function twice(): number { return size * 2; } } function area(size: number): number { return size * Shop.twice(); } export const out = area(3);",
};
