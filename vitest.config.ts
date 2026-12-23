import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";
import { forHost, hostSplit } from "./vitest.macos.ts";
import { TIMED_PROJECTS, timingFilesOf, timingProjectOf } from "./vitest.timing.ts";

// Vitest 5 has no workspace file: every workspace is an inline project here.
// Seven projects have a twin named <project>-timing (guard-timing, shield-node-timing, harden-timing, prove-timing,
// api-timing, e2e-timing, fuzz-timing): the files listed in vitest.timing.ts, which hold a time bound that the load of the full
// run distorts, run there — whole, one file at a time, after every other file. To run all of a package's tests, name
// both: `npx vitest run --project guard --project guard-timing` (and `--project e2e --project e2e-timing`).
// Run one project with `npx vitest run --project <name>` (names: protocol, shield-node, guard, harden, prove, api, range, console, e2e, fuzz, gate, sdk).
// Vitest 5 no longer excludes build output by default, so every project has an explicit include.
const include = ["test/**/*.test.{ts,tsx}"];
const abs = (path: string): string => fileURLToPath(new URL(path, import.meta.url));

interface PackageProject {
  name: string;
  root: string;
  environment: "node" | "happy-dom";
  testTimeout?: number;
  /** Environment of the test workers. */
  env?: Record<string, string>;
  /** Files run before each test file (absolute paths). */
  setupFiles?: string[];
  /** Command line options of the test processes. */
  execArgv?: string[];
  /** Its test files. Default: what is under `test/`. */
  include?: string[];
}

/**
 * A package's project, and — when vitest.timing.ts lists files of it — its late twin: the same settings, only those
 * files, one at a time (`fileParallelism: false`), in a group of its own after the ordinary projects (group 0).
 */
function packageProjects(project: PackageProject) {
  const { name, root, environment, testTimeout, env, setupFiles, execArgv } = project;
  const own = project.include ?? include;
  const shared = {
    root,
    environment,
    ...(testTimeout === undefined ? {} : { testTimeout }),
    ...(env === undefined ? {} : { env }),
    ...(setupFiles === undefined ? {} : { setupFiles }),
    ...(execArgv === undefined ? {} : { execArgv }),
  };
  const late = timingFilesOf(name);
  if (late.length === 0) return [{ extends: true as const, test: { name, ...shared, include: own } }];
  return [
    { extends: true as const, test: { name, ...shared, include: own, exclude: late } },
    {
      extends: true as const,
      test: {
        name: timingProjectOf(name),
        ...shared,
        include: late,
        fileParallelism: false,
        sequence: { groupOrder: TIMED_PROJECTS.indexOf(name) + 1 },
      },
    },
  ];
}

/**
 * The HTTP end-to-end project, and its late twin (D-196): the model engine's files, which start the sandbox
 * self-test, engine children and the broker child under the 20 s test timeout. As packageProjects does it.
 */
function e2eProjects() {
  const shared = {
    root: "./tests/e2e",
    environment: "node" as const,
    testTimeout: 20_000,
    hookTimeout: 30_000,
    // Slice 24c3: the HTTP tests make their Organizations through the public route, which is closed by default.
    env: { AR_PUBLIC_ORGANIZATIONS: "1" },
  };
  // The HTTP journey lives at the workspace root (journey.http.test.ts); Playwright files are *.e2e.ts.
  const e2eInclude = ["*.test.ts", ...include];
  const late = timingFilesOf("e2e");
  return [
    { extends: true as const, test: { name: "e2e", ...shared, include: e2eInclude, exclude: late } },
    {
      extends: true as const,
      test: {
        name: timingProjectOf("e2e"),
        ...shared,
        include: late,
        fileParallelism: false,
        sequence: { groupOrder: TIMED_PROJECTS.indexOf("e2e") + 1 },
      },
    },
  ];
}

/**
 * Every project, whichever part of the CI split (vitest.macos.ts) a run covers: the configuration as a whole, for the
 * tests that inspect it (tools/gate/test/timing.test.ts). The default export below is this list for the run at hand.
 */
export const allProjects = [
  ...packageProjects({ name: "protocol", root: "./packages/protocol", environment: "node" }),
  ...packageProjects({ name: "shield-node", root: "./packages/shield-node", environment: "node" }),
  // Guard is browser code: happy-dom gives it browser globals; every browser API it uses is also injectable.
  ...packageProjects({ name: "guard", root: "./packages/guard", environment: "happy-dom" }),
  // Harden starts a thread on its own module file (slice 48c), which is TypeScript here. The thread takes over the
  // options of its process, and Node 22.12, the oldest line, strips types only when told to.
  ...packageProjects({
    name: "harden",
    root: "./packages/harden",
    environment: "node",
    execArgv: ["--experimental-strip-types"],
  }),
  // The Reverse Assessment core: its code runner starts worker_threads workers, each call up to 5 s.
  ...packageProjects({ name: "prove", root: "./packages/prove", environment: "node", testTimeout: 20_000 }),
  ...packageProjects({
    name: "api",
    root: "./apps/api",
    environment: "node",
    // Slice 24c3: tests that start the whole API (`startApi`) make Organizations through the public route.
    env: { AR_PUBLIC_ORGANIZATIONS: "1" },
    // Slice 28e: with AR_TEST_ALL_ON_SERVER the tests' own databases are on a PostgreSQL server.
    setupFiles: [abs("./apps/api/test/server-mode.ts")],
  }),
  // Slice 43: hostile input made up by the thousand. A fixed seed here; new ones at night (tests/e2e/fuzz/run.ts).
  ...packageProjects({ name: "fuzz", root: "./tests/e2e/fuzz", environment: "node", include: ["*.test.ts"] }),
  ...packageProjects({ name: "range", root: "./apps/range", environment: "node" }),
  {
    extends: true,
    plugins: [react()],
    resolve: {
      alias: [
        // The Console's import alias (tsconfig "paths").
        { find: /^@\//, replacement: `${abs("./apps/console/src")}/` },
        // Next resolves "server-only" itself; outside Next it must resolve to an empty module.
        { find: /^server-only$/, replacement: abs("./node_modules/next/dist/compiled/server-only/empty.js") },
      ],
    },
    test: {
      name: "console",
      root: "./apps/console",
      environment: "happy-dom",
      include,
      setupFiles: ["./test/setup.ts"],
    },
  },
  {
    extends: true,
    // The release-gate runner (slice 18e): its own unit tests; the gate's real checks run only from `npm run gate:release`.
    test: { name: "gate", root: "./tools/gate", environment: "node", include },
  },
  {
    extends: true,
    // The SDK build, pack and verify tooling (slice 23). Its tests compile and pack into temporary folders, run a
    // real `npm install` against a loopback registry and run three suites again on the compiled output.
    test: {
      name: "sdk",
      root: "./tools/sdk",
      environment: "node",
      include,
      testTimeout: 300_000,
      hookTimeout: 300_000,
    },
  },
  ...e2eProjects(),
];

export default defineConfig({
  test: {
    // No test may reach a real model provider: the provider's variables are removed from every test worker.
    setupFiles: [abs("./vitest.provider-guard.ts")],
    // Each CI job runs one part of the files (vitest.macos.ts); with VITEST_HOST unset, all of them.
    projects: forHost(allProjects, hostSplit()),
  },
});
