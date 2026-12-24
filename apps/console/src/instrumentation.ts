// Next.js calls `register` once, before the server takes requests (slice 61). The import is inside the condition, so
// that the build for the Edge runtime, which has no process to end, leaves the module out.
export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { startOrExit } = await import("./lib/start.ts");
    startOrExit();
  }
}
