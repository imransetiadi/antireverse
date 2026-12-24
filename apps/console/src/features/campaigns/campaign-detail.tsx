import {
  CAMPAIGN_LIMITS,
  type Campaign,
  type CampaignFinding,
  type CampaignReport,
  type CampaignRequest,
  campaignEngineKind,
  modelDroppedSentence,
  SCAN_FOREIGN_ORIGIN,
  scanCoverageSentence,
  scanDroppedSentence,
} from "@antireverse/protocol";
import Link from "next/link";
import type { ReactNode } from "react";
import { buttonClass } from "@/components/button.tsx";
import { Card } from "@/components/card.tsx";
import { Icon } from "@/components/icons.tsx";
import { SeverityBadge } from "@/components/severity-badge.tsx";
import { CELL, DATA, HEAD } from "@/features/policy/table.ts";
import { formatBytes, formatDateTime, formatLatency } from "@/lib/format.ts";
import { type CampaignNotice as PageNotice, ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";
import { AutoRefresh } from "./auto-refresh.tsx";
import { CampaignNotice, EngineTag } from "./campaign-notice.tsx";
import { CampaignStatusChip, FindingKindChip, FindingStateChip } from "./campaign-status.tsx";
import {
  cutLiteral,
  endedChecksText,
  endReasonText,
  isActive,
  LOCATION_LABEL,
  REFUSAL_LABEL,
  REQUEST_ACCOUNT_LABEL,
  REQUEST_SOURCE_LABEL,
  SEND_FAILURE_LABEL,
} from "./labels.ts";
import { StopCampaign } from "./stop-campaign.tsx";

/** How often the page of a queued or running Campaign reads its data again. */
export const REFRESH_SECONDS = 5;

/** Rows of the request log on the page of an active Campaign, which reads itself again so often: the last ones (D-455). */
const REQUESTS_SHOWN_WHILE_ACTIVE = 100;

const SECTION = "flex flex-col gap-3";
const SECTION_TITLE = "heading-4";
const MONO = "code-3 break-all";

/** A term and its description. A list may group them in one `div` only, so what the group spans goes on it (`span`). */
function Fact({ term, span = "", children }: { term: string; span?: string; children: ReactNode }) {
  return (
    <div className={`flex min-w-0 flex-col gap-1 ${span}`.trim()}>
      <dt className="caption-1 text-fg-muted">{term}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

function When({ iso, none, testId }: { iso: string | null; none: string; testId?: string }) {
  if (iso === null) {
    return (
      <span data-testid={testId} className="body-5 text-fg-subtle">
        {none}
      </span>
    );
  }
  const time = formatDateTime(iso);
  return (
    <time data-testid={testId} dateTime={time.iso} title={time.iso} className="code-3">
      {time.text}
    </time>
  );
}

/** Why the Campaign is where it is: what it waits for or does, or why it ended, in a plain sentence. */
function whyText(campaign: Campaign): string {
  if (campaign.end_reason !== null) return endReasonText(campaign.end_reason, campaign.engine);
  if (campaign.status === "running") return t("campaign.end.active.running", { seconds: REFRESH_SECONDS });
  return t("campaign.end.active.queued");
}

function Facts({ campaign }: { campaign: Campaign }) {
  const { stop } = campaign;
  return (
    <Card>
      <dl data-testid="campaign-facts" className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        <Fact term={t("campaign.fact.status")}>
          <CampaignStatusChip status={campaign.status} />
        </Fact>
        <Fact term={t("campaign.fact.why")} span="md:col-span-1 lg:col-span-2">
          <span data-testid="campaign-why" className="body-4 text-fg">
            {whyText(campaign)}
          </span>
        </Fact>
        <Fact term={t("campaign.fact.target")}>
          <Link href={ROUTES.target(campaign.target_id)} className={MONO}>
            {campaign.host}
          </Link>
        </Fact>
        <Fact term={t("campaign.fact.intensity")}>
          <span className="code-2">{campaign.intensity}</span>
        </Fact>
        <Fact term={t("campaign.engine")}>
          <EngineTag engine={campaign.engine} />
        </Fact>
        <Fact term={t("campaign.fact.rules")}>
          <span data-testid="campaign-roe" title={campaign.roe_sha256} className={MONO}>
            {campaign.roe_id}
          </span>
        </Fact>
        <Fact term={t("campaign.fact.requests")}>
          <span data-testid="campaign-requests" className="code-3">
            {t("campaigns.requests", { sent: campaign.requests_sent, refused: campaign.requests_refused })}
          </span>
        </Fact>
        <Fact term={t("campaign.fact.bytes")}>
          <span className="code-3">{formatBytes(campaign.response_bytes)}</span>
        </Fact>
        <Fact term={`${t("campaign.fact.created")} ${t("campaigns.zone")}`}>
          <When iso={campaign.created_at} none={t("campaign.fact.never")} />
        </Fact>
        <Fact term={`${t("campaign.fact.started")} ${t("campaigns.zone")}`}>
          <When
            iso={campaign.started_at}
            none={t(isActive(campaign.status) ? "campaign.fact.notYet" : "campaign.fact.never")}
            testId="campaign-started"
          />
        </Fact>
        <Fact term={`${t("campaign.fact.finished")} ${t("campaigns.zone")}`}>
          <When iso={campaign.finished_at} none={t("campaign.fact.notYet")} testId="campaign-finished" />
        </Fact>
        <Fact term={t("campaign.fact.staging")} span="md:col-span-2 lg:col-span-3">
          <span data-testid="campaign-staging" className="body-5 text-fg">
            {t(campaign.staging_declared ? "campaign.fact.staging.value" : "campaign.fact.production.value", {
              key: campaign.created_by,
            })}
          </span>
        </Fact>
        {campaign.accounts === undefined ? null : (
          <Fact term={t("campaign.fact.accounts")} span="md:col-span-2 lg:col-span-3">
            <span data-testid="campaign-accounts" className="body-5 text-fg">
              {t("campaign.fact.accounts.value", {
                accounts: campaign.accounts.map((account) => t("campaign.fact.accounts.one", account)).join(", "),
              })}
            </span>
          </Fact>
        )}
        {stop === null ? null : (
          <Fact term={t("campaign.fact.stop")} span="md:col-span-2 lg:col-span-3">
            <span data-testid="campaign-stop-request" className="body-5 text-fg">
              {t("campaign.fact.stop.value", {
                key: stop.requested_by,
                time: formatDateTime(stop.requested_at).text,
                reason: stop.reason,
              })}
            </span>
          </Fact>
        )}
      </dl>
    </Card>
  );
}

/**
 * What a row of the request log asked for. A sent request, and a refused probe of the engine's catalog, show their
 * method and target. Of a refused probe that was not of the catalog nothing it asked for is kept (it is text an engine
 * chose): the row shows the method as `GET`, `HEAD` or "another method", and roughly how much was asked for.
 */
function requestText(request: CampaignRequest): string {
  const method =
    request.method === null
      ? t("campaign.requests.unknown")
      : request.method === "OTHER"
        ? t("campaign.requests.other-method")
        : request.method;
  if (request.target !== null || request.outcome !== "refused") {
    // A path the AI model wrote is shown cut (D-177); every target here is text, never a link.
    const target = request.source === "literal" ? cutLiteral(request.target ?? "") : (request.target ?? "");
    return `${method} ${target}`.trim();
  }
  // How much was asked for is kept as one of four sizes (D-113), never as a count.
  const size =
    request.asked_chars === null || request.asked_chars === 0
      ? "campaign.requests.asked.nothing"
      : request.asked_chars === 256
        ? "campaign.requests.asked.256"
        : request.asked_chars === 1024
          ? "campaign.requests.asked.1024"
          : "campaign.requests.asked.more";
  return t("campaign.requests.not-kept", { method, size: t(size) });
}

/**
 * What one Finding rests on, as the gate redacted it: the request, the status, the kept headers and at most 200
 * characters of the response around what the check matched (nothing else of a response is kept). Everything here is
 * text of the tested system: it is rendered as text only — never as HTML and never as a link — and the matched text
 * sits in a block that scrolls inside itself.
 */
function Evidence({ finding }: { finding: CampaignFinding }) {
  const { evidence } = finding;
  const headers = Object.entries(evidence.headers);
  const judged = finding.kind === "ai-judged";
  const target = finding.path_source === "literal" ? cutLiteral(evidence.target) : evidence.target;
  return (
    <div className="flex flex-col gap-3">
      <p data-testid="finding-evidence-note" className="body-5 text-fg-muted">
        {t(
          judged
            ? "campaign.evidence.note.judged"
            : finding.kind === "host-verified"
              ? "campaign.evidence.note.verified"
              : "campaign.evidence.note",
        )}
      </p>
      <dl className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Fact term={t("campaign.evidence.request")}>
          <code data-testid="finding-request" className={MONO}>{`${evidence.method} ${target}`}</code>
        </Fact>
        <Fact term={t("campaign.evidence.status")}>
          <span data-testid="finding-status" className="code-3">
            {evidence.status}
          </span>
        </Fact>
        {evidence.account === undefined ? null : (
          <Fact term={t("campaign.evidence.account")}>
            <span data-testid="finding-account" className="body-5 text-fg">
              {t(REQUEST_ACCOUNT_LABEL[evidence.account])}
            </span>
          </Fact>
        )}
        {evidence.foreign_origin === undefined ? null : (
          <Fact term={t("campaign.evidence.foreign-origin")}>
            <span data-testid="finding-foreign-origin" className="body-5 text-fg">
              {t("campaign.requests.foreign-origin", { origin: SCAN_FOREIGN_ORIGIN })}
            </span>
          </Fact>
        )}
        {evidence.location === null ? null : (
          <Fact term={t("campaign.evidence.location")}>
            <span data-testid="finding-location" className="body-5 text-fg">
              {t(LOCATION_LABEL[evidence.location])}
            </span>
          </Fact>
        )}
        <Fact term={t("campaign.evidence.headers")} span="md:col-span-2">
          {headers.length === 0 ? (
            <span data-testid="finding-headers" className="body-5 text-fg-muted">
              {t("campaign.evidence.headers.none")}
            </span>
          ) : (
            <ul data-testid="finding-headers" className={`flex list-none flex-col gap-1 ${MONO}`}>
              {headers.map(([name, value]) => (
                <li key={name}>{`${name}: ${value}`}</li>
              ))}
            </ul>
          )}
        </Fact>
      </dl>
      <div className="flex flex-col gap-1">
        {judged ? null : <p className="caption-1 text-fg-muted">{t("campaign.evidence.excerpt")}</p>}
        {evidence.excerpt.length === 0 ? (
          <p data-testid="finding-excerpt-none" className="body-5 text-fg-muted">
            {t(finding.kind === "ai-judged" ? "campaign.evidence.excerpt.judged" : "campaign.evidence.excerpt.none")}
          </p>
        ) : (
          <section
            aria-label={t("campaign.evidence.excerpt.label", { id: finding.check_id })}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
            tabIndex={0}
            className="max-h-24 overflow-auto rounded-control border border-border-strong bg-bg px-3 py-2"
          >
            <pre data-testid="finding-excerpt" className="code-3 break-all whitespace-pre-wrap">
              {evidence.excerpt}
            </pre>
          </section>
        )}
        {evidence.size_bucket === undefined ? null : (
          <p className="body-5 text-fg-muted">
            {t("campaign.evidence.size")}{" "}
            <span data-testid="finding-size" className="text-fg">
              {t("campaign.evidence.size.atMost", { bytes: evidence.size_bucket.toLocaleString("en-US") })}
            </span>
          </p>
        )}
        {evidence.truncated ? (
          <p data-testid="finding-truncated" className="body-5 text-fg-muted">
            {t("campaign.evidence.truncated")}
          </p>
        ) : null}
      </div>
    </div>
  );
}

function Findings({ findings, active }: { findings: readonly CampaignFinding[]; active: boolean }) {
  if (findings.length === 0) {
    return (
      <p data-testid="campaign-findings-empty" className="body-4 text-fg-muted">
        {t(active ? "campaign.findings.empty.active" : "campaign.findings.empty.ended")}
      </p>
    );
  }
  return (
    <>
      <p data-testid="campaign-findings-count" className="code-3 text-fg-muted">
        {findings.length === 1
          ? t("campaign.findings.count.one")
          : t("campaign.findings.count", { count: findings.length })}
      </p>
      <ul className="flex list-none flex-col gap-3">
        {findings.map((finding) => (
          <li key={`${finding.check_id}:${finding.path}`}>
            <Card>
              <article
                data-testid="campaign-finding"
                data-check-id={finding.check_id}
                data-severity={finding.severity}
                className="flex flex-col gap-3"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <FindingStateChip state={finding.state} />
                  {finding.kind === undefined ? null : <FindingKindChip kind={finding.kind} />}
                  <span className="code-3 text-fg-muted">
                    {t(finding.class === undefined ? "campaign.finding.check" : "campaign.finding.class", {
                      id: finding.check_id,
                    })}
                  </span>
                </div>
                <h3 className="heading-6">{finding.title}</h3>
                {finding.description === undefined ? null : (
                  <p data-testid="finding-description" className="max-w-3xl body-4 text-fg">
                    {finding.description}
                  </p>
                )}
                <p className="body-5 text-fg-muted">
                  {t("campaign.finding.path")}{" "}
                  <code data-testid="finding-path" className={`${MONO} text-fg`}>
                    {finding.path_source === "literal" ? cutLiteral(finding.path) : finding.path}
                  </code>
                  {finding.path_source === "literal" ? (
                    <>
                      {" "}
                      <span
                        data-testid="finding-path-source"
                        title={t("campaign.finding.path.literal.help")}
                        className="caption-1 text-fg-muted"
                      >
                        {t("campaign.finding.path.literal")}
                      </span>
                    </>
                  ) : null}
                </p>
                <p className="body-5 text-fg-muted">
                  {t("campaign.finding.seen", {
                    first: formatDateTime(finding.first_seen_at).text,
                    last: formatDateTime(finding.last_seen_at).text,
                  })}
                </p>
                <Evidence finding={finding} />
              </article>
            </Card>
          </li>
        ))}
      </ul>
    </>
  );
}

const REQUEST_COLUMNS = [
  "campaign.requests.col.seq",
  "campaign.requests.col.time",
  "campaign.requests.col.request",
  "campaign.requests.col.outcome",
  "campaign.requests.col.result",
  "campaign.requests.col.bytes",
  "campaign.requests.col.ms",
] as const;

/** What came of a request: its status, why no response came, or why the gate refused the probe. */
function resultText(request: CampaignRequest): string {
  if (request.outcome === "refused") {
    return t("campaign.requests.reason", {
      reason: request.reason === null ? t("campaign.requests.unknown") : t(REFUSAL_LABEL[request.reason]),
    });
  }
  // Slice 15a, second review: the row was written and a stop came before the request went out.
  if (request.outcome === "not_sent") return t("campaign.requests.notSent.result");
  if (request.status !== null) return t("campaign.requests.status", { status: request.status });
  return t("campaign.requests.noResponse", {
    failure: request.failure === null ? t("campaign.requests.unknown") : t(SEND_FAILURE_LABEL[request.failure]),
  });
}

/** Every probe the engine asked for, oldest first: sent with its answer, or refused with the reason. Text only. */
function RequestLog({ requests }: { requests: readonly CampaignRequest[] }) {
  if (requests.length === 0) {
    return (
      <p data-testid="campaign-requests-empty" className="body-4 text-fg-muted">
        {t("campaign.requests.empty")}
      </p>
    );
  }
  const caption = t("campaign.requests.caption");
  return (
    <section
      aria-label={caption}
      // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
      tabIndex={0}
      className="overflow-x-auto"
    >
      <table className="w-full border-collapse body-5">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="border-border border-b">
            {REQUEST_COLUMNS.map((column) => (
              <th key={column} scope="col" className={HEAD}>
                {t(column)}
                {column === "campaign.requests.col.time" ? (
                  <span className="text-fg-subtle"> {t("campaigns.zone")}</span>
                ) : null}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {requests.map((request) => {
            const at = formatDateTime(request.at);
            const refused = request.outcome === "refused";
            return (
              <tr
                key={request.seq}
                data-testid="request-row"
                data-outcome={request.outcome}
                className="border-border border-b"
              >
                <td className={`${DATA} text-fg-muted`}>{request.seq}</td>
                <td className={`${DATA} whitespace-nowrap text-fg-muted`}>
                  <time dateTime={at.iso} title={at.iso}>
                    {at.text}
                  </time>
                </td>
                <td data-testid="request-target" className={`${DATA} min-w-40 break-all`}>
                  {requestText(request)}
                  {request.source === undefined || request.source === null ? null : (
                    <span data-testid="request-source" className="block caption-1 text-fg-muted">
                      {t(REQUEST_SOURCE_LABEL[request.source])}
                    </span>
                  )}
                  {request.account === undefined || request.account === null ? null : (
                    <span data-testid="request-account" className="block caption-1 text-fg-muted">
                      {t(REQUEST_ACCOUNT_LABEL[request.account])}
                    </span>
                  )}
                  {request.foreign_origin === undefined ? null : (
                    <span data-testid="request-foreign-origin" className="block caption-1 text-fg-muted">
                      {t("campaign.requests.foreign-origin", { origin: SCAN_FOREIGN_ORIGIN })}
                    </span>
                  )}
                </td>
                <td className={`${CELL} whitespace-nowrap`}>
                  <span
                    data-testid="request-outcome"
                    className={`inline-flex items-center gap-1 caption-1 ${refused ? "text-sev-medium" : "text-fg"}`}
                  >
                    <Icon name={refused || request.outcome === "not_sent" ? "prohibit" : "check"} />
                    {t(
                      refused
                        ? "campaign.requests.refused"
                        : request.outcome === "not_sent"
                          ? "campaign.requests.notSent"
                          : "campaign.requests.sent",
                    )}
                  </span>
                </td>
                <td data-testid="request-result" className={`${CELL} min-w-40`}>
                  {resultText(request)}
                </td>
                <td className={`${DATA} whitespace-nowrap text-fg-muted`}>{formatBytes(request.bytes)}</td>
                <td className={`${DATA} whitespace-nowrap text-fg-muted`}>
                  {refused ? "" : formatLatency(request.ms)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

/** Whole cents as dollars: `1.09`. The API sends a tenant cents only. */
function centsText(cents: number): string {
  const whole = Number.isSafeInteger(cents) && cents >= 0 ? cents : 0;
  return `${Math.floor(whole / 100)}.${String(whole % 100).padStart(2, "0")}`;
}

function checksText(campaign: Campaign): string {
  if (campaign.checks !== null) return endedChecksText(campaign.engine, campaign.checks);
  // A model Campaign has no catalog of checks: "no check ran" would be the scripted engine's sentence (L11).
  if (campaignEngineKind(campaign.engine) === "model") return t("campaign.checks.model");
  return t(isActive(campaign.status) ? "campaign.checks.pending" : "campaign.checks.none");
}

interface CampaignViewProps {
  /** The Campaign with its Findings and limits, as the API's report holds them. */
  report: CampaignReport;
  /** Its request log, oldest first. */
  requests: readonly CampaignRequest[];
  /** The address asks to confirm the stop. */
  confirmStop: boolean;
  /** What the page says once after a change. */
  notice?: PageNotice | undefined;
}

/**
 * One Campaign: what it is and is not, its status and why, the Stop button for as long as it is queued or running,
 * its checks, its Findings with redacted evidence, its request log and its report. While it is active the page reads
 * its data again every few seconds — through the router, or through a meta refresh without JavaScript (not while the
 * stop step is open: a reload would empty the reason).
 */
export function CampaignView({ report, requests, confirmStop, notice }: CampaignViewProps) {
  const { campaign } = report;
  const active = isActive(campaign.status);
  const kind = campaignEngineKind(report.engine);
  const shown = active ? requests.slice(-REQUESTS_SHOWN_WHILE_ACTIVE) : requests;
  return (
    <>
      {active ? <AutoRefresh seconds={REFRESH_SECONDS} /> : null}
      {active && !confirmStop ? (
        <noscript>
          <meta httpEquiv="refresh" content={String(REFRESH_SECONDS)} />
        </noscript>
      ) : null}
      <CampaignNotice engine={report.engine} notice={report.notice} />
      {notice === "ended" ? (
        <p
          role="status"
          data-testid="campaign-notice-ended"
          className="max-w-3xl rounded-card border border-border p-3"
        >
          {t("campaign.notice.ended")}
        </p>
      ) : null}
      {notice === "report-failed" ? (
        <p
          role="alert"
          data-testid="campaign-notice-report"
          className="max-w-3xl rounded-card border border-sev-medium p-3"
        >
          {t("campaign.notice.reportFailed")}
        </p>
      ) : null}

      <section aria-labelledby="campaign-facts-title" className={SECTION}>
        <h2 id="campaign-facts-title" className={SECTION_TITLE}>
          {t("campaign.facts")}
        </h2>
        <Facts campaign={campaign} />
        {active ? (
          <>
            <StopCampaign campaign={{ id: campaign.id, host: campaign.host }} confirmStop={confirmStop} />
            <div>
              <Link href={ROUTES.campaign(campaign.id)} prefetch={false} data-testid="campaign-refresh">
                {t("campaign.refresh")}
              </Link>
            </div>
          </>
        ) : null}
      </section>

      <section aria-labelledby="campaign-checks-title" className={SECTION}>
        <h2 id="campaign-checks-title" className={SECTION_TITLE}>
          {t("campaign.checks.title")}
        </h2>
        <p data-testid="campaign-checks" className="body-4 text-fg">
          {checksText(campaign)}
        </p>
        {campaign.coverage === undefined ? null : (
          <p data-testid="campaign-coverage" className="max-w-3xl body-4 text-fg">
            {scanCoverageSentence(campaign.coverage)}
          </p>
        )}
        {campaign.endpoints_listed === undefined || campaign.endpoints_listed === 0 ? null : (
          <p data-testid="campaign-endpoints-listed" className="body-5 text-fg-muted">
            {campaign.endpoints_listed === 1
              ? t("campaign.checks.listed.one")
              : t("campaign.checks.listed", { count: campaign.endpoints_listed })}
          </p>
        )}
      </section>

      <section aria-labelledby="campaign-findings-title" className={SECTION}>
        <h2 id="campaign-findings-title" className={SECTION_TITLE}>
          {t("campaign.findings.title")}
        </h2>
        {report.findings_dropped === 0 ? null : kind === "stand-in" ? (
          <p
            role="alert"
            data-testid="campaign-findings-dropped"
            className="max-w-3xl rounded-card border border-sev-high p-3 body-4 text-fg"
          >
            {t("campaign.findings.dropped", { count: report.findings_dropped })}
          </p>
        ) : (
          // A model Campaign: a report Airverse did not accept is not a lost Finding, and it ended nothing (M1). Of the
          // scanner: more Findings than a Campaign keeps.
          <p
            role="status"
            data-testid="campaign-findings-dropped"
            className="max-w-3xl rounded-card border border-border p-3 body-4 text-fg"
          >
            {kind === "model"
              ? modelDroppedSentence(report.findings_dropped)
              : scanDroppedSentence(report.findings_dropped)}
          </p>
        )}
        <Findings findings={report.findings} active={active} />
      </section>

      <section aria-labelledby="campaign-requests-title" className={SECTION}>
        <h2 id="campaign-requests-title" className={SECTION_TITLE}>
          {t("campaign.requests.title")}
        </h2>
        <p data-testid="campaign-requests-lead" className="body-5 text-fg-muted">
          {t("campaign.requests.lead", { max: CAMPAIGN_LIMITS.storedRequestsMax })}
        </p>
        {shown.length < requests.length ? (
          <p data-testid="campaign-requests-last" className="body-5 text-fg-muted">
            {t("campaign.requests.last", { shown: shown.length, count: requests.length })}
          </p>
        ) : null}
        <RequestLog requests={shown} />
      </section>

      <section aria-labelledby="campaign-report-title" data-testid="campaign-report" className={SECTION}>
        <h2 id="campaign-report-title" className={SECTION_TITLE}>
          {t("campaign.report.title")}
        </h2>
        <CampaignNotice engine={report.engine} notice={report.notice} />
        {kind === "stand-in" || report.summary === null ? null : (
          <p data-testid="campaign-report-summary" className="max-w-3xl body-4 text-fg">
            {report.summary}
          </p>
        )}
        {report.model?.spend === undefined ? null : (
          <p className="body-5 text-fg-muted">
            {t("campaign.spend")}{" "}
            <span data-testid="campaign-spend" className="text-fg tabular-nums">
              {t("campaign.spend.value", { spent: centsText(report.model.spend.usd_cents) })}
            </span>
          </p>
        )}
        <p className="max-w-3xl body-5 text-fg-muted">{t("campaign.report.lead")}</p>
        <div>
          {/* A plain link to the route handler: it checks the session and answers with the file; a refusal comes back here. */}
          <a
            href={ROUTES.campaignReport(campaign.id)}
            data-testid="campaign-report-download"
            className={buttonClass("secondary")}
          >
            {t("campaign.report.download")}
          </a>
        </div>
        <div className="flex flex-col gap-1">
          <h3 className="heading-6">{t("campaign.report.limits")}</h3>
          <ul className="flex max-w-3xl list-disc flex-col gap-1 ps-4 body-5 text-fg-muted">
            {report.limits.map((limit) => (
              <li key={limit} data-testid="campaign-report-limit">
                {limit}
              </li>
            ))}
          </ul>
        </div>
      </section>
    </>
  );
}
