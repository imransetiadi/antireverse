// Slice 42: a run of all journeys fails when a route of the Console was in none of them, so that a new page cannot
// escape the accessibility scan (support/test.ts). A run of some files says nothing about the others.
import { readdirSync } from "node:fs";
import { basename, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import type { FullConfig, FullResult, Reporter, Suite, TestCase, TestResult } from "@playwright/test/reporter";
import { consoleRoutes, SCANNED } from "./routes.ts";

const JOURNEYS = dirname(dirname(fileURLToPath(import.meta.url)));

/** The routes that `scanned` leaves out, when every file of `journeys` ran; undefined for a run of some. */
export function missedRoutes(
  ran: readonly string[],
  journeys: readonly string[],
  scanned: ReadonlySet<string>,
  routes: readonly string[],
): string[] | undefined {
  if (journeys.some((file) => !ran.includes(file))) return undefined;
  return routes.filter((route) => !scanned.has(route));
}

export default class ScannedRoutes implements Reporter {
  readonly #scanned = new Set<string>();
  #ran: string[] = [];

  onBegin(_config: FullConfig, suite: Suite): void {
    this.#ran = [...new Set(suite.allTests().map((test) => basename(test.location.file)))];
  }

  onTestEnd(_test: TestCase, result: TestResult): void {
    for (const { type, description } of result.annotations) {
      if (type === SCANNED && description !== undefined) this.#scanned.add(description);
    }
  }

  async onEnd(result: FullResult): Promise<{ status?: FullResult["status"] } | undefined> {
    if (result.status !== "passed") return undefined;
    const journeys = readdirSync(JOURNEYS).filter((name) => name.endsWith(".e2e.ts"));
    const missed = missedRoutes(this.#ran, journeys, this.#scanned, consoleRoutes());
    if (missed === undefined || missed.length === 0) return undefined;
    process.stderr.write(
      `No journey opened these pages, so none was checked for accessibility:\n  ${missed.join("\n  ")}\n`,
    );
    return { status: "failed" };
  }
}
