import { describe, expect, it } from "vitest";
import {
  type AuthorizeRequest,
  type AuthorizeResult,
  type AuthorizeStartRequest,
  AuthorizeStartRequestSchema,
  type AuthorizeState,
  authorizeStart,
  authorizeTest,
  INTENSITIES,
  type RulesOfEngagementVersion,
} from "../src/index.ts";

// Slice 50 (D-371): the start of a Campaign is judged without a path. `authorizeStart` holds every rule of
// `authorizeTest` except the excluded paths: a Target proven by its DNS record starts whatever the Rules of
// Engagement say about the well-known file, and a Campaign outside its window is still refused before it runs.

describe("authorizeStart", () => {
  const T1 = "tgt_000000000000000000000001";
  const T2 = "tgt_000000000000000000000002";
  const T3 = "tgt_000000000000000000000003";
  const T4 = "tgt_000000000000000000000004";
  const current: RulesOfEngagementVersion = {
    id: "roe_000000000000000000000001",
    scope: [T1, T3],
    exclusions: ["/admin", "/.well-known"],
    intensity: "safe-active",
    window: { days: ["mon", "tue", "wed", "thu", "fri"], from: "09:00", to: "17:00" },
    contacts: ["security@example.com"],
    signed_by: "key_0123456789abcdef01234567",
    signed_at: "2026-11-09T08:00:00.000Z",
    content_sha256: "0".repeat(64),
  };
  const state: AuthorizeState = {
    targets: [
      { id: T1, host: "shop.acme-shop.io", status: "verified", verified_at: "2026-11-09T08:00:00.000Z" },
      { id: T2, host: "pending.acme-shop.io", status: "pending", verified_at: null },
      { id: T3, host: "lapsed.acme-shop.io", status: "lapsed", verified_at: "2026-11-09T08:00:00.000Z" },
      { id: T4, host: "other.acme-shop.io", status: "verified", verified_at: "2026-11-09T08:00:00.000Z" },
    ],
    current,
  };
  const ok: AuthorizeStartRequest = {
    host: "shop.acme-shop.io",
    intensity: "passive",
    at: "2026-11-09T10:00:00.000Z",
  };
  const refused = (reason: string): AuthorizeResult => ({ allowed: false, reason }) as AuthorizeResult;
  const allowed: AuthorizeResult = { allowed: true, roe_id: current.id };

  it("allows a start that passes every rule and names the version", () => {
    expect(authorizeStart(state, ok)).toEqual(allowed);
    expect(authorizeStart(state, { ...ok, intensity: "safe-active" })).toEqual(allowed);
    expect(authorizeStart(state, { ...ok, host: "SHOP.acme-shop.io." })).toEqual(allowed);
  });

  it("never refuses for an excluded path: not for the well-known file's, not when every path is excluded", () => {
    // The same Rules refuse the file's path as a request.
    expect(
      authorizeTest(state, { ...ok, path: "/.well-known/airverse-verification.txt" } satisfies AuthorizeRequest),
    ).toEqual(refused("path_excluded"));
    expect(authorizeStart(state, ok)).toEqual(allowed);
    const everything: AuthorizeState = { ...state, current: { ...current, exclusions: ["/"] } };
    expect(authorizeTest(everything, { ...ok, path: "/products" })).toEqual(refused("path_excluded"));
    expect(authorizeStart(everything, ok)).toEqual(allowed);
  });

  it("refuses a host that is unknown, not verified, without Rules or out of scope", () => {
    expect(authorizeStart(state, { ...ok, host: "evil.acme-shop.io" })).toEqual(refused("target_unknown"));
    expect(authorizeStart(state, { ...ok, host: "127.0.0.1" })).toEqual(refused("target_unknown"));
    expect(authorizeStart(state, { ...ok, host: "" })).toEqual(refused("target_unknown"));
    expect(authorizeStart(state, { ...ok, host: "pending.acme-shop.io" })).toEqual(refused("target_not_verified"));
    expect(authorizeStart(state, { ...ok, host: "lapsed.acme-shop.io" })).toEqual(refused("target_not_verified"));
    expect(authorizeStart({ ...state, current: null }, ok)).toEqual(refused("no_rules_of_engagement"));
    expect(authorizeStart(state, { ...ok, host: "other.acme-shop.io" })).toEqual(refused("out_of_scope"));
  });

  it("refuses a Target whose last successful check is more than 26 hours old, by `freshAt` when given", () => {
    const at = (verifiedAt: string | null): AuthorizeState => ({
      ...state,
      targets: [{ id: T1, host: "shop.acme-shop.io", status: "verified", verified_at: verifiedAt }],
    });
    expect(authorizeStart(at("2026-11-08T08:00:00.000Z"), ok)).toEqual(allowed);
    expect(authorizeStart(at("2026-11-08T07:59:59.999Z"), ok)).toEqual(refused("target_not_verified"));
    expect(authorizeStart(at(null), ok)).toEqual(refused("target_not_verified"));
    // The API's clock decides, not the time asked about.
    expect(authorizeStart(state, ok, { freshAt: "2026-11-10T11:00:00.000Z" })).toEqual(refused("target_not_verified"));
    expect(authorizeStart(state, ok, { freshAt: "2026-11-10T09:59:59.999Z" })).toEqual(allowed);
    expect(authorizeStart(state, ok, { freshAt: "not a time" })).toEqual(refused("target_not_verified"));
  });

  it("refuses an intensity above the signed one, and a time outside the window", () => {
    expect(authorizeStart(state, { ...ok, intensity: "full" })).toEqual(refused("intensity_exceeds"));
    expect(authorizeStart(state, { ...ok, at: "2026-11-09T17:00:00.000Z" })).toEqual(refused("outside_window"));
    expect(authorizeStart(state, { ...ok, at: "2026-11-09T08:59:59.999Z" })).toEqual(refused("outside_window"));
    // Both wrong: the intensity is named first, as in `authorizeTest`.
    expect(authorizeStart(state, { ...ok, intensity: "full", at: "2026-11-09T20:00:00.000Z" })).toEqual(
      refused("intensity_exceeds"),
    );
  });

  it("answers as `authorizeTest` does for a path that is not excluded, for every state and request of a table", () => {
    const states: AuthorizeState[] = [
      state,
      { ...state, current: null },
      { ...state, current: { ...current, exclusions: [] } },
      { ...state, current: { ...current, intensity: "passive" } },
      { ...state, current: { ...current, scope: [T4] } },
      { ...state, targets: [] },
    ];
    const hosts = ["shop.acme-shop.io", "pending.acme-shop.io", "lapsed.acme-shop.io", "other.acme-shop.io", "x.io"];
    const times = [
      "2026-11-09T10:00:00.000Z",
      "2026-11-09T18:00:00.000Z",
      "2026-11-14T10:00:00.000Z",
      "2026-11-12T10:00:00.000Z",
      "not a time",
    ];
    const freshAts = [undefined, "2026-11-09T10:00:00.000Z", "2026-11-12T10:00:00.000Z"];
    let compared = 0;
    const seen = new Set<string>();
    for (const one of states) {
      for (const host of hosts) {
        for (const intensity of INTENSITIES) {
          for (const at of times) {
            for (const freshAt of freshAts) {
              const options = freshAt === undefined ? {} : { freshAt };
              const start = authorizeStart(one, { host, intensity, at }, options);
              // "/products" is excluded by none of the states.
              expect(start).toEqual(authorizeTest(one, { host, path: "/products", intensity, at }, options));
              seen.add(start.allowed ? "allowed" : start.reason);
              compared++;
            }
          }
        }
      }
    }
    expect(compared).toBe(6 * 5 * 3 * 5 * 3);
    // The table reaches every answer but the one `authorizeStart` cannot give.
    expect([...seen].sort()).toEqual([
      "allowed",
      "intensity_exceeds",
      "no_rules_of_engagement",
      "out_of_scope",
      "outside_window",
      "target_not_verified",
      "target_unknown",
    ]);
  });

  it("does not mutate the state", () => {
    const frozen = structuredClone(state);
    authorizeStart(state, ok);
    expect(state).toEqual(frozen);
  });

  it("AuthorizeStartRequest validates the request, normalises the host and carries no path", () => {
    expect(AuthorizeStartRequestSchema.parse({ ...ok, host: "Shop.Acme-Shop.io." })).toEqual(ok);
    expect(AuthorizeStartRequestSchema.parse({ ...ok, path: "/admin" })).toEqual(ok);
    for (const patch of [{ host: "10.0.0.1" }, { intensity: "max" }, { at: "tomorrow" }, { at: undefined }]) {
      expect(AuthorizeStartRequestSchema.safeParse({ ...ok, ...patch }).success).toBe(false);
    }
  });
});
