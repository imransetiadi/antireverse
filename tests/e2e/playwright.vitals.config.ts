// The Console's lab Core Web Vitals gate (PB-19, PERFORMANCE.md §15): the same API as the browser journeys, but the
// Console is the production build (`next build` then `next start`), because `next dev` is not what a user loads.
// Run it with `npm run vitals -w @antireverse/e2e`. Lab numbers on a shared machine; they catch a regression and do not
// measure SLO-08, which counts the page loads of real users (see console-vitals.vitals.ts).
import { defineConfig, type PlaywrightTestConfig } from "@playwright/test";
import base, { CONSOLE_PORT, CONSOLE_URL } from "./playwright.config.ts";

const servers = (base.webServer ?? []) as Exclude<PlaywrightTestConfig["webServer"], undefined | null>;
const [api] = Array.isArray(servers) ? servers : [servers];
if (api === undefined) throw new Error("The journeys' config has no API server.");
const apiEnv = api.env as Record<string, string>;

export default defineConfig({
  ...base,
  testMatch: "**/*.vitals.ts",
  timeout: 240_000,
  outputDir: "./test-results-vitals",
  webServer: [
    api,
    {
      name: "console-production",
      command: "npm run build -w @antireverse/console && npm run start -w @antireverse/console",
      ...(api.cwd === undefined ? {} : { cwd: api.cwd }),
      env: {
        PORT: String(CONSOLE_PORT),
        AR_API_URL: apiEnv.AR_API_URL ?? `http://127.0.0.1:${apiEnv.PORT}`,
        AR_NEXT_DIST_DIR: ".next/vitals",
      },
      url: `${CONSOLE_URL}/sign-in`,
      reuseExistingServer: false,
      timeout: 600_000,
      stdout: "pipe",
      stderr: "pipe",
      gracefulShutdown: { signal: "SIGTERM", timeout: 3_000 },
    },
  ],
});
