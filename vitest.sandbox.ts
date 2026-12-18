// Which test files need macOS (CI split; owner decision 2026-12-18, Jev pick "b" at 0.6 confidence).
//
// The Campaign engine's sandbox is proven only with macOS sandbox-exec (D-173, D-175); on Linux an unwrapped engine
// child can signal its launcher. So the files that start the sandbox or an engine child run on macOS, and every other
// file runs on Linux. CI sets VITEST_HOST to say which half a job runs; unset, everything runs (a developer's Mac).
//
// The macOS half is: the whole `prove` project (and prove-timing), and the end-to-end files listed here.
// The rule for a new test: if it starts an engine child, the sandbox self-test or the broker child, it belongs here.

export type HostSplit = "macos" | "linux" | undefined;

/** The half this run covers, from VITEST_HOST. Anything but "macos" or "linux" means both halves. */
export function hostSplit(env: NodeJS.ProcessEnv = process.env): HostSplit {
  const value = env.VITEST_HOST;
  return value === "macos" || value === "linux" ? value : undefined;
}

/** Projects that run wholly on macOS (with their late twins). */
export const MACOS_PROJECTS: readonly string[] = ["prove", "prove-timing"];

/** End-to-end files that run on macOS, relative to tests/e2e. */
export const MACOS_E2E_FILES: readonly string[] = [
  "campaign-model-eval-plan.test.ts",
  "campaign-model-eval-report.http.test.ts",
  "campaign-model-eval-runner.http.test.ts",
  "campaign-model-eval.http.test.ts",
  "campaign-model-findings.http.test.ts",
  "campaign-model-injection.http.test.ts",
  "campaign-model.http.test.ts",
  "campaign-never-destructive.http.test.ts",
  "campaign-review.http.test.ts",
  "campaign-scope.http.test.ts",
  "campaign-spend.http.test.ts",
  "campaign.http.test.ts",
  "kill-switch-drill.http.test.ts",
  "reverse-assessment-12b.http.test.ts",
  "reverse-assessment.http.test.ts",
];

interface ProjectLike {
  test: { name: string; include: string[]; exclude?: string[] };
}

/** The projects of one half. Each file runs in exactly one half (tests/e2e/... and tools/gate check the list). */
export function forHost<T extends ProjectLike>(projects: T[], split: HostSplit): T[] {
  if (split === undefined) return projects;
  const out: T[] = [];
  for (const project of projects) {
    const { name } = project.test;
    if (MACOS_PROJECTS.includes(name)) {
      if (split === "macos") out.push(project);
    } else if (name === "e2e" || name === "e2e-timing") {
      const test = { ...project.test };
      if (split === "linux") {
        test.exclude = [...(test.exclude ?? []), ...MACOS_E2E_FILES];
      } else if (name === "e2e") {
        // The ordinary project keeps its own exclusions (the late files), so a late file still runs only in its twin.
        test.include = [...MACOS_E2E_FILES];
      } else {
        test.include = test.include.filter((file) => MACOS_E2E_FILES.includes(file));
      }
      out.push({ ...project, test });
    } else if (split === "linux") {
      out.push(project);
    }
  }
  return out;
}
