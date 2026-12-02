// runCampaignEngine (slice 15a, D-105 item 1; a child process since slice 15b, D-154): one Campaign engine per engine
// child, talking to its host by lines on its standard streams only. The host answers each probe through `request` —
// the API passes its request gate — and is told each check and Finding. A stop kills the child: `signal` aborts → the
// child is killed (SIGKILL) and the promise rejects with an AbortError; at `deadlineMs` it rejects with a
// TimeoutError. Whatever the child says is untrusted: a probe is handed to `request` as it came (the gate judges it),
// and checks and Findings are for the caller to validate. The stand-in needs no network-denial wrapper (D-156): it
// asks for nothing but its catalog, and the permission model, the empty environment and the gate are what bound it.
import { CAMPAIGN_LIMITS, type CampaignExchange, type CampaignIntensity } from "@antireverse/protocol";
import { type EngineChildEntry, memoryError, startEngineChild, unmonitoredError } from "./child-host.ts";
import { type NetworkDenyWrapper, networkDenyWrapper } from "./netdeny.ts";
import type { EngineCheck, EngineFinding } from "./stand-in-core.ts";

export const CAMPAIGN_ENGINE_LIMITS = Object.freeze({
  /** Milliseconds allowed after the Campaign's wall time before the engine child is killed. */
  graceMs: 10_000,
});

export type WorkerMessage =
  | { t: "request"; id: number; probe: unknown }
  | { t: "check"; check: EngineCheck }
  | { t: "finding"; finding: EngineFinding }
  | { t: "done" }
  | { t: "error" };
export type HostMessage = { t: "exchange"; id: number; exchange: CampaignExchange };

export interface RunCampaignEngineOptions {
  intensity: CampaignIntensity;
  /** Answers one probe. The probe is whatever the engine posted: judge it. Never rejects. */
  request(probe: unknown): Promise<CampaignExchange>;
  onCheck(check: unknown): void;
  onFinding(finding: unknown): void | Promise<void>;
  /** Aborting kills the engine child. */
  signal?: AbortSignal;
  /** Default: the Campaign's wall time plus `CAMPAIGN_ENGINE_LIMITS.graceMs`. */
  deadlineMs?: number;
  /**
   * Whether the child runs under the operating-system wrapper. Default: wherever this platform has one. The API
   * passes what its start-up self-test proved (D-175: without a proven wrapper the stand-in runs unsandboxed).
   */
  netDeny?: boolean;
  /** Tests only: another wrapper. */
  wrapper?: NetworkDenyWrapper | null;
  /** Tests only: a hostile child in place of the stand-in's. */
  entry?: EngineChildEntry;
  /** Told the engine child's process id once it is started (tests, and the stop bound). */
  onChild?(pid: number | undefined): void;
}

function domError(message: string, name: "AbortError" | "TimeoutError"): Error {
  return new DOMException(message, name) as unknown as Error;
}

/** Runs the stand-in engine in an engine child until it is done. Resolves when the engine finished its catalog. */
export function runCampaignEngine(options: RunCampaignEngineOptions): Promise<void> {
  const { signal } = options;
  if (signal?.aborted) return Promise.reject(domError("The Campaign was stopped.", "AbortError"));
  const deadlineMs = options.deadlineMs ?? CAMPAIGN_LIMITS.wallTimeS * 1000 + CAMPAIGN_ENGINE_LIMITS.graceMs;
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    // Findings are handed over in order. However the run ends — done, stopped, over its deadline, failed — the end
    // waits for the Findings already handed over: the caller never ends a Campaign while one is still being stored.
    let reported: Promise<void> = Promise.resolve();
    const settle = (action: () => void): void => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      child.kill();
      void reported.then(action, action);
    };
    const onAbort = (): void => settle(() => reject(domError("The Campaign was stopped.", "AbortError")));
    const child = startEngineChild({
      entry: options.entry ?? "stand-in",
      init: { intensity: options.intensity },
      // Wrapped wherever this platform has a wrapper (step A review, H-1): the stand-in needs no network, and the
      // wrapper is also what keeps a child from signalling other processes and from the file system. Where there is
      // none the stand-in still runs, under the permission model alone.
      netDeny: options.netDeny ?? networkDenyWrapper() !== null,
      ...(options.wrapper === undefined ? {} : { wrapper: options.wrapper }),
      deadlineMs,
      // The stand-in answers at once; the watchdog is for a child that hangs. The deadline bounds the run.
      idleMs: deadlineMs,
      onMessage(raw) {
        const message = raw as WorkerMessage;
        if (settled) return;
        if (message.t === "request" && Number.isInteger(message.id)) {
          const { id } = message;
          options.request(message.probe).then(
            (exchange) => {
              if (!settled) child.send({ t: "exchange", id, exchange } satisfies HostMessage);
            },
            () => settle(() => reject(new Error("The Campaign gate failed."))),
          );
        } else if (message.t === "check") {
          options.onCheck(message.check);
        } else if (message.t === "finding") {
          const { finding } = message;
          reported = reported.then(() => options.onFinding(finding)).catch(() => {});
        } else if (message.t === "done") {
          settle(resolve);
        } else if (message.t === "error") {
          settle(() => reject(new Error("The Campaign engine stopped with an error.")));
        }
      },
    });
    options.onChild?.(child.pid);
    signal?.addEventListener("abort", onAbort, { once: true });
    void child.ended.then((end) => {
      if (end.by === "memory") settle(() => reject(memoryError()));
      else if (end.by === "unmonitored") settle(() => reject(unmonitoredError()));
      else if (end.by === "deadline")
        settle(() => reject(domError("The Campaign engine ran over its deadline.", "TimeoutError")));
      else settle(() => reject(new Error("The Campaign engine child ended without finishing.")));
    });
  });
}
