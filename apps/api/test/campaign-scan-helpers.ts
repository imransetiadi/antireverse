import {
  type AuthorizeResult,
  CAMPAIGN_FINDING_TABLE,
  type CampaignEndpoint,
  type CampaignEndReason,
  type CampaignEvidence,
  type CampaignIntensity,
  isPathExcluded,
  type ScanFindingClass,
} from "@antireverse/protocol";
import { createGate, type GateRecord, type GateSend } from "../src/campaign/gate.ts";
import {
  createScanState,
  runScanCampaign,
  SCAN_GATE_PROFILE,
  scanChecks,
  scanCoverage,
  scanJudge,
} from "../src/campaign/scan-host.ts";
import type { PinnedResponse } from "../src/prove/verify.ts";

// A scanner Campaign against a function: the real gate with every dependency a stand-in, and a clock that only moves
// when a request waits or runs. Nothing opens a socket.

export const HOST = "shop.acme-shop.io";
const ROE = "roe_0123456789abcdef01234567";

export interface FakeAnswer {
  status?: number;
  headers?: Record<string, string>;
  body?: string;
}

export interface ScanOptions {
  intensity?: CampaignIntensity;
  queries?: "none" | "allowed";
  exclusions?: string[];
  endpoints?: CampaignEndpoint[];
  /** Milliseconds each request takes. */
  takes?: number;
  /** Ends the Campaign after this many requests, as the owner's stop does. */
  stopAfter?: number;
  /** The store's answer to a report: default stored. */
  report?: (name: ScanFindingClass) => "unverified" | null | Promise<never>;
}

export interface KeptFinding {
  class: ScanFindingClass;
  path: string;
  source: string;
  state: "unverified" | "confirmed";
  evidence: CampaignEvidence;
}

export async function scan(answer: (target: string, n: number) => FakeAnswer | null, options: ScanOptions = {}) {
  const intensity = options.intensity ?? "safe-active";
  const exclusions = options.exclusions ?? [];
  const state = createScanState(intensity, options.queries ?? "allowed");
  let clock = 1_000_000;
  const sent: GateSend[] = [];
  const rows: GateRecord[] = [];
  const ends: CampaignEndReason[] = [];
  const findings: KeptFinding[] = [];
  const controller = new AbortController();
  const gate = createGate({
    campaign: { id: "cmp_0123456789abcdef01234567", host: HOST, roeId: ROE, intensity },
    judge: scanJudge(state),
    profile: SCAN_GATE_PROFILE,
    control: async () => ({ killed: false, suspended: false, stopRequested: false, deletionPending: false }),
    authorize: async ({ path }): Promise<AuthorizeResult> =>
      isPathExcluded(path, exclusions) ? { allowed: false, reason: "path_excluded" } : { allowed: true, roe_id: ROE },
    async transport(send): Promise<PinnedResponse> {
      sent.push(send);
      clock += options.takes ?? 20;
      if (options.stopAfter === sent.length) controller.abort("owner_stop");
      const given = answer(send.target, sent.length);
      if (given === null) return { ok: false, reason: "timeout", bytesRead: 100 };
      const whole = Buffer.from(given.body ?? "");
      const body = whole.subarray(0, send.bodyBytesMax);
      return {
        ok: true,
        status: given.status ?? 200,
        headers: { "content-type": "application/json", ...given.headers },
        headerBytes: 100,
        body,
        truncated: body.length < whole.length,
        remoteAddress: "203.0.113.10",
        bytesRead: body.length + 100,
      };
    },
    async record(entry) {
      rows.push({ ...entry });
    },
    async settle(entry) {
      const index = rows.findIndex((row) => row.seq === entry.seq);
      rows[index] = { ...entry };
    },
    now: () => clock,
    async sleep(ms) {
      clock += ms;
    },
    signal: controller.signal,
    onEnd(reason) {
      ends.push(reason);
      controller.abort(reason);
    },
  });
  const started = clock;
  await runScanCampaign({
    campaign: { host: HOST },
    exclusions,
    endpoints: options.endpoints ?? [],
    gate,
    state,
    findings: {
      async report(finding) {
        const said = (await options.report?.(finding.class)) ?? "unverified";
        if (options.report !== undefined && options.report(finding.class) === null) return null;
        const { class: name, path, path_source, evidence } = finding;
        // As the database: one Finding for a class and a path, of the table.
        if (CAMPAIGN_FINDING_TABLE[name].kind !== "host-verified") throw new Error("not a class of the scanner");
        if (findings.some((entry) => entry.class === name && entry.path === path)) throw new Error("twice");
        if (rows.find((row) => row.seq === finding.seq)?.outcome !== "sent") throw new Error("not a sent request");
        findings.push({ class: name, path, source: path_source, state: "unverified", evidence });
        return said;
      },
      async confirm({ class: name, path }) {
        const finding = findings.find((entry) => entry.class === name && entry.path === path);
        if (finding !== undefined) finding.state = "confirmed";
        return finding !== undefined;
      },
    },
  });
  return {
    findings,
    state,
    rows,
    targets: sent.map((send) => send.target),
    sent,
    end: gate.ended(),
    ends,
    coverage: scanCoverage(state),
    checks: scanChecks(state),
    seconds: (clock - started) / 1000,
  };
}
