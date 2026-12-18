// Which test files need macOS (the CI split; owner's decision 2026-12-18, Jev picks at 0.6 and 0.99 confidence).
//
// Most of the suite runs on Linux. What cannot pass there runs on macOS: the Campaign engine's sandbox, which is proven
// only with macOS sandbox-exec (D-173, D-175) — on Linux an unwrapped engine child can signal its launcher and the
// engine's memory limit is not measured the same way — and the few tests that expect a case-insensitive file system or
// the layout of a Mac's paths. CI sets VITEST_HOST to say which half a job runs; unset, everything runs (a developer's
// Mac). Each test file runs in exactly one half: tools/gate/test/host-split.test.ts proves it with real Vitest runs.
//
// A file is added here only when it fails on Linux for a reason of the platform, with the reason written down. It is
// never skipped, weakened or made optional: it runs, unchanged, on macOS.

export type HostSplit = "macos" | "linux" | undefined;

/** The half this run covers, from VITEST_HOST. Anything but "macos" or "linux" means both halves. */
export function hostSplit(env: NodeJS.ProcessEnv = process.env): HostSplit {
  const value = env.VITEST_HOST;
  return value === "macos" || value === "linux" ? value : undefined;
}

/** Projects that run wholly on macOS, late twins included: the Reverse Assessment core and the Campaign sandbox. */
export const MACOS_PROJECTS: readonly string[] = ["prove", "prove-timing"];

export interface MacosFile {
  /** Relative to the repository root. */
  file: string;
  why: string;
}

const ENGINE = "starts an engine child, the sandbox self-test or the broker child (macOS sandbox-exec)";
const e2e = (name: string): MacosFile => ({ file: `tests/e2e/${name}`, why: ENGINE });

/** Files, outside the macOS projects, that run on macOS. Sorted by path. */
export const MACOS_FILES: readonly MacosFile[] = [
  {
    file: "apps/api/test/campaign-model-host.test.ts",
    why: "hostile engine children; M-1 (a child that holds too much memory) does not finish on Linux",
  },
  {
    file: "packages/shield-node/test/static.test.ts",
    why: "expects /files/PRIVATE/… to be served by express.static, which only a case-insensitive file system does",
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
  {
    file: "tools/gate/test/review.test.ts",
    why: "M5 builds a differently cased path from /Users/ and detects the file system with macOS `stat -f`",
  },
  {
    file: "tools/sdk/test/equivalence.test.ts",
    why: "runs the whole shield-node suite again, static.test.ts included, on source and compiled output",
  },
];

interface ProjectLike {
  test: { name: string; root: string; include: string[]; exclude?: string[] };
}

const rootOf = (project: ProjectLike): string => project.test.root.replace(/^\.\//, "").replace(/\/$/, "");

/** The macOS files of a project, relative to its root (as `include` and `exclude` want them). */
function macosFilesOf(project: ProjectLike): string[] {
  const prefix = `${rootOf(project)}/`;
  return MACOS_FILES.filter((entry) => entry.file.startsWith(prefix)).map((entry) => entry.file.slice(prefix.length));
}

/**
 * The projects of one half. On Linux a project keeps everything but its macOS files. On macOS only the macOS projects
 * and, of the others, only their macOS files: an ordinary project keeps its own exclusions (so a late file still runs
 * only in its late twin), and a late twin, which names its files, keeps those that are macOS files.
 */
export function forHost<T extends ProjectLike>(projects: T[], split: HostSplit): T[] {
  if (split === undefined) return projects;
  const out: T[] = [];
  for (const project of projects) {
    if (MACOS_PROJECTS.includes(project.test.name)) {
      if (split === "macos") out.push(project);
      continue;
    }
    const files = macosFilesOf(project);
    if (split === "linux") {
      out.push(
        files.length === 0
          ? project
          : { ...project, test: { ...project.test, exclude: [...(project.test.exclude ?? []), ...files] } },
      );
      continue;
    }
    const exclude = project.test.exclude ?? [];
    const named = !project.test.include.some((pattern) => pattern.includes("*"));
    const own = named
      ? files.filter((file) => project.test.include.includes(file))
      : files.filter((file) => !exclude.includes(file));
    if (own.length > 0) out.push({ ...project, test: { ...project.test, include: own } });
  }
  return out;
}
