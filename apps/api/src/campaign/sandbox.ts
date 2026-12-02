// Whether the engine children of this host run inside the operating system's sandbox (slice 15b; D-175 and the
// step B review, M4). Three states, and they are different things:
//
// - `no_wrapper`: this host has no wrapper. Children run under Node's permission model alone — the gap the owner
//   accepted for the stand-in (D-175). The model engine stays off.
// - `wrapper_unproven`: there is a wrapper, and the self-test did not prove it (it could not run, or it showed a
//   hole). Children are STILL started through it — an unproven wrapper is not a reason to run without one — and the
//   model engine stays off.
// - `proven`: the self-test proved the wrapper. Only then may the model engine run.
//
// A self-test that could not run (`no_answer`, `control_failed`) is tried again, three times in all: a busy machine
// at the start must not decide the matter for the life of the process. One that showed a hole is not tried again.
import { type NetworkDenial, type NetworkDenyWrapper, selfTestNetworkDenied } from "@antireverse/prove";

export type EngineChildrenState = "not_tested" | "no_wrapper" | "wrapper_unproven" | "proven";

export interface SandboxProof {
  state: Exclude<EngineChildrenState, "not_tested">;
  /** True only for a proof. */
  sandboxed: boolean;
  /** The self-test's last reason, or null for a proof. */
  reason: string | null;
  /** Self-tests run. */
  attempts: number;
}

const ATTEMPTS = 3;
const PAUSE_MS = 250;
/** The self-test said nothing about the wrapper: it could not run. */
const COULD_NOT_RUN: ReadonlySet<string | null> = new Set(["no_answer", "control_failed"]);

export function engineChildrenState(denial: NetworkDenial | null): EngineChildrenState {
  if (denial === null) return "not_tested";
  if (denial.denied) return "proven";
  return denial.reason === "no_wrapper" ? "no_wrapper" : "wrapper_unproven";
}

export async function proveEngineSandbox(
  options: {
    /** Tests only: another wrapper, or none (null). */
    wrapper?: NetworkDenyWrapper | null | undefined;
    selfTest?: (options: { wrapper?: NetworkDenyWrapper | null }) => Promise<NetworkDenial>;
    pause?: (ms: number) => Promise<void>;
  } = {},
): Promise<SandboxProof> {
  const selfTest = options.selfTest ?? selfTestNetworkDenied;
  const pause = options.pause ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  let denial: NetworkDenial = { denied: false, reason: "no_answer" };
  let attempts = 0;
  while (attempts < ATTEMPTS) {
    if (attempts > 0) await pause(PAUSE_MS);
    attempts += 1;
    denial = await selfTest(options.wrapper === undefined ? {} : { wrapper: options.wrapper });
    if (denial.denied || !COULD_NOT_RUN.has(denial.reason)) break;
  }
  const state = engineChildrenState(denial) as SandboxProof["state"];
  return { state, sandboxed: state === "proven", reason: state === "proven" ? null : denial.reason, attempts };
}
