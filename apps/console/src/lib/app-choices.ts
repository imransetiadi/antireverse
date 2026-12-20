import type { AppChoice } from "@/features/apps/app-scope.tsx";
import { ApiError, listApps } from "@/lib/api.ts";

/** The Organization's Apps as pickers and columns need them; an API refusal (for example a scope) leaves the list empty. */
export async function loadAppChoices(key: string): Promise<AppChoice[]> {
  try {
    const listed = await listApps(key);
    return listed.apps.map((app) => ({ id: app.id, name: app.name }));
  } catch (error) {
    if (error instanceof ApiError) return [];
    throw error;
  }
}
