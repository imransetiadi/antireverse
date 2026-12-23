// The routes of the Console, read from its source: every folder of the App Router with a `page.tsx`. The accessibility
// scan (support/test.ts) names the route it scanned, and a full run fails when one was never scanned
// (support/scanned-routes.ts).
import { readdirSync } from "node:fs";
import { relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

/** The annotation in which a journey names a route that it scanned. */
export const SCANNED = "scanned-route";

const APP = fileURLToPath(new URL("../../../apps/console/src/app", import.meta.url));

/** Such as `/`, `/apps/new` and `/apps/[appId]/live`: those without a parameter first, so that `/apps/new` wins. */
export function consoleRoutes(root: string = APP): string[] {
  return readdirSync(root, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name === "page.tsx")
    .map((entry) => `/${relative(root, entry.parentPath).split(sep).join("/")}`)
    .sort((a, b) => a.split("[").length - b.split("[").length || (a < b ? -1 : 1));
}

/** The route that answers `pathname`, or undefined for a path without a page (it shows "not found"). */
export function routeOf(pathname: string, routes: readonly string[]): string | undefined {
  const parts = pathname.split("/");
  return routes.find((route) => {
    const wanted = route.split("/");
    return (
      wanted.length === parts.length &&
      wanted.every((part, index) => (part.startsWith("[") ? parts[index] !== "" : part === parts[index]))
    );
  });
}
