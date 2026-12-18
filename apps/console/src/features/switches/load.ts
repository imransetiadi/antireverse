import "server-only";
import type { SwitchesResponse } from "@antireverse/protocol";
import { getSwitches, UnauthorizedError } from "@/lib/api.ts";

/**
 * The kill switches in force for the Organization (slice 18i, step F), for the banner and the top bar of a page: null
 * when they could not be read (an older API, a refusal, an outage), so the page still renders. A key the API no
 * longer accepts is passed on.
 */
export async function switchesOrNull(key: string): Promise<SwitchesResponse | null> {
  try {
    return await getSwitches(key);
  } catch (error) {
    if (error instanceof UnauthorizedError) throw error;
    return null;
  }
}

/** The AppShell's `switches` of a page of one App, or of the Organization (no App). */
export async function shellSwitches(
  key: string,
  appId?: string,
): Promise<{ state: SwitchesResponse; appId?: string } | null> {
  const state = await switchesOrNull(key);
  if (state === null) return null;
  return appId === undefined ? { state } : { state, appId };
}
