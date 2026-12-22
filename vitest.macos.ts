// Which part of the CI split a test file belongs to (owner's decision 2026-12-18, Jev picks at 0.6 and 0.99 confidence).
//
// Most of the suite runs in the Linux job. Two short lists do not:
// - what cannot pass on Linux needs macOS: the Campaign engine's sandbox, which is proven only with macOS sandbox-exec
//   (D-173, D-175); on Linux an unwrapped engine child can signal its launcher and the engine's memory limit is not
//   measured the same way. No CI job runs these since 2026-12-19 (QASUITE.md, "Tests that no CI job runs").
// - a file that starts whole Vitest runs with wall-clock budgets needs a machine with nothing beside it: a CI job of its
//   own (slice 32a, D-280).
// CI sets VITEST_HOST to say which part a job runs; unset, everything runs (a developer's machine). Each test file is in
// exactly one part: tools/gate/test/host-split.test.ts proves it with real Vitest runs.
//
// A file is listed here only when it fails in the Linux job for a reason of the platform or of the load, with the reason
// written down. It is never skipped, weakened or made optional: it runs, unchanged, in its own part.

export type HostSplit = "macos" | "linux" | "alone" | undefined;

/** The part this run covers, from VITEST_HOST. Anything but "macos", "linux" or "alone" means every part. */
export function hostSplit(env: NodeJS.ProcessEnv = process.env): HostSplit {
  const value = env.VITEST_HOST;
  return value === "macos" || value === "linux" || value === "alone" ? value : undefined;
}

/** Projects that run wholly on macOS, late twins included: the Reverse Assessment core and the Campaign sandbox. */
export const MACOS_PROJECTS: readonly string[] = ["prove", "prove-timing"];

export interface ListedFile {
  /** Relative to the repository root. */
  file: string;
  why: string;
}

const ENGINE = "starts an engine child, the sandbox self-test or the broker child (macOS sandbox-exec)";
const e2e = (name: string): ListedFile => ({ file: `tests/e2e/${name}`, why: ENGINE });

/** Files, outside the macOS projects, that run on macOS. Sorted by path. */
export const MACOS_FILES: readonly ListedFile[] = [
  {
    file: "apps/api/test/campaign-model-host.test.ts",
    why: "hostile engine children; M-1 (a child that holds too much memory) does not finish on Linux",
  },
  e2e("campaign-model-eval-plan.test.ts"),
  e2e("campaign-model-eval-report.http.test.ts"),
  e2e("campaign-model-eval-runner.http.test.ts"),
  e2e("campaign-model-eval.http.test.ts"),
  e2e("campaign-model-findings.http.test.ts"),
  e2e("campaign-model-injection.http.test.ts"),
  e2e("campaign-model.http.test.ts"),
  e2e("campaign-never-destructive.http.test.ts"),
  e2e("campaign-review.http.test.ts"),
  e2e("campaign-scope.http.test.ts"),
  e2e("campaign-spend.http.test.ts"),
  e2e("campaign.http.test.ts"),
  e2e("kill-switch-drill.http.test.ts"),
  e2e("reverse-assessment-12b.http.test.ts"),
  e2e("reverse-assessment.http.test.ts"),
];

/** Files that run with nothing beside them, in a CI job of their own. */
export const ALONE_FILES: readonly ListedFile[] = [
  {
    file: "tools/sdk/test/equivalence.test.ts",
    why: "runs the whole suites of the SDK packages twice, on source and compiled output, with wall-clock budgets a busy machine pushes over (the gate runs it too: sdk-equivalence)",
  },
];

interface ProjectLike {
  test: { name: string; root: string; include: string[]; exclude?: string[] };
}

const rootOf = (project: ProjectLike): string => project.test.root.replace(/^\.\//, "").replace(/\/$/, "");

/** The files of a list that belong to a project, relative to its root (as `include` and `exclude` want them). */
function filesOf(project: ProjectLike, list: readonly ListedFile[]): string[] {
  const prefix = `${rootOf(project)}/`;
  return list.filter((entry) => entry.file.startsWith(prefix)).map((entry) => entry.file.slice(prefix.length));
}

/** The suffix of the project that runs a project's files alone. */
export const ALONE_SUFFIX = "-alone";

/**
 * The projects of one part. On Linux a project keeps everything but its listed files. On macOS only the macOS projects
 * and, of the others, only their macOS files: an ordinary project keeps its own exclusions (so a late file still runs
 * only in its late twin), and a late twin, which names its files, keeps those that are macOS files. "alone" is only the
 * files of ALONE_FILES, each project's in a project of its own, one file at a time and one project after the other.
 */
export function forHost<T extends ProjectLike>(projects: T[], split: HostSplit): T[] {
  if (split === undefined) return projects;
  const out: T[] = [];
  for (const project of projects) {
    if (MACOS_PROJECTS.includes(project.test.name)) {
      if (split === "macos") out.push(project);
      continue;
    }
    const exclude = project.test.exclude ?? [];
    if (split === "linux") {
      const elsewhere = [...filesOf(project, MACOS_FILES), ...filesOf(project, ALONE_FILES)];
      out.push(
        elsewhere.length === 0
          ? project
          : { ...project, test: { ...project.test, exclude: [...exclude, ...elsewhere] } },
      );
      continue;
    }
    const named = !project.test.include.some((pattern) => pattern.includes("*"));
    const own = filesOf(project, split === "macos" ? MACOS_FILES : ALONE_FILES).filter((file) =>
      named ? project.test.include.includes(file) : !exclude.includes(file),
    );
    if (own.length === 0) continue;
    const test = { ...project.test, include: own };
    if (split === "alone") {
      const name = `${project.test.name}${ALONE_SUFFIX}`;
      Object.assign(test, { name, fileParallelism: false, sequence: { groupOrder: out.length } });
    }
    out.push({ ...project, test });
  }
  return out;
}
