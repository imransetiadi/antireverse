// Slice 42: which route of the Console a page is, and which routes no journey opened.
import { describe, expect, it } from "vitest";
import { consoleRoutes, routeOf } from "./support/routes.ts";
import { missedRoutes } from "./support/scanned-routes.ts";

const routes = consoleRoutes();

describe("the routes of the Console", () => {
  it("are read from its pages", () => {
    expect(routes).toContain("/");
    expect(routes).toContain("/apps/new");
    expect(routes).toContain("/apps/[appId]/builds/[buildId]");
    expect(routes.length).toBeGreaterThanOrEqual(36);
  });

  it.each([
    ["/", "/"],
    ["/apps", "/apps"],
    ["/apps/new", "/apps/new"],
    ["/apps/app_1/live", "/apps/[appId]/live"],
    ["/prove/campaigns/new", "/prove/campaigns/new"],
    ["/prove/campaigns/cmp_1", "/prove/campaigns/[campaignId]"],
    ["/apps/app_1/nothing", undefined],
    ["/incidents/", undefined],
  ])("%s is %s", (path, route) => {
    expect(routeOf(path, routes)).toBe(route);
  });
});

describe("the routes that no journey opened", () => {
  const journeys = ["a.e2e.ts", "b.e2e.ts"];

  it("are named when every journey ran", () => {
    expect(missedRoutes(journeys, journeys, new Set(["/apps"]), ["/apps", "/ops"])).toEqual(["/ops"]);
    expect(missedRoutes(journeys, journeys, new Set(["/apps", "/ops"]), ["/apps", "/ops"])).toEqual([]);
  });

  it("are not asked for when only some ran", () => {
    expect(missedRoutes(["a.e2e.ts"], journeys, new Set(["/apps"]), ["/apps", "/ops"])).toBeUndefined();
  });
});
