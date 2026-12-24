import { checkSettings } from "./settings.ts";

/** Ends the process when a setting cannot be read: one line that names it and no stack, as the API does. */
export function startOrExit(): void {
  try {
    checkSettings();
  } catch (error) {
    console.error(`console failed to start: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
