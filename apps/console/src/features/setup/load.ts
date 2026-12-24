import "server-only";
import type { EnvironmentShieldVersions } from "@antireverse/protocol";
import { redirect } from "next/navigation";
import { getAppSetup, UnauthorizedError } from "@/lib/api.ts";
import { ROUTES } from "@/lib/routes.ts";
import { doneCount } from "./setup-state.ts";

/** What the pages of an App and the list of Apps say about an App beside their own data. */
export interface AppHints {
  /** How many set-up steps of the App's own Environment are done, for "Set up: n of 3" (slice 16). */
  setupDone: number | null;
  /** The Shield versions that the App's Environments reported (slice 56). */
  shieldVersions: EnvironmentShieldVersions[] | null;
}

/**
 * The hints of an App, both from one request (D-430). Null each when the API could not say, the versions also when it is
 * one from before slice 56: a hint that fails never breaks the screen that shows it. A 401 goes to sign-in, as every
 * screen does for its own data.
 */
export async function loadAppHints(key: string, appId: string): Promise<AppHints> {
  try {
    const { setup, shield_versions: shieldVersions } = await getAppSetup(key, appId);
    return { setupDone: doneCount(setup), shieldVersions: shieldVersions ?? null };
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    return { setupDone: null, shieldVersions: null };
  }
}
