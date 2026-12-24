import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { networkInterfaces } from "node:os";
import { dirname, join } from "node:path";
import {
  CAMPAIGNS_VARIABLE,
  type CampaignCatalogProbe,
  MODEL_ENGINE_VARIABLES,
  type ParsedCidr,
  parseTrustedProxies,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
  spendMonth,
  type TrustedProxies,
} from "@antireverse/protocol";
import { type NetworkDenial, type NetworkDenyWrapper, refuseInspectorSignal } from "@antireverse/prove";
import { serve } from "@hono/node-server";
import { type AppDeps, createApp } from "./app.ts";
import type { Assessor } from "./assess/assessor.ts";
import { proveAssessor } from "./assess/prove-assessor.ts";
import { type AssessmentRunner, type AssessmentRunnerOptions, createAssessmentRunner } from "./assess/runner.ts";
import { type AttestationKeys, createAttestationKeys } from "./attestation/keys.ts";
import { devCodeSink, readSignInSettings, type SignInDeps, smtpCodeSink } from "./auth/sign-in.ts";
import { createEventBus, type EventBus } from "./bus.ts";
import {
  campaignEngineChoice,
  type ModelEngine,
  type ModelEngineTesting,
  startModelEngine,
} from "./campaign/model-engine.ts";
import {
  type CampaignEngineRunner,
  type CampaignModelObserver,
  type CampaignRunner,
  type CampaignTesting,
  createCampaignRunner,
  type EngineSandbox,
} from "./campaign/runner.ts";
import { proveEngineSandbox } from "./campaign/sandbox.ts";
import type { SettledCall, SpendAlert } from "./campaign/spend.ts";
import { createSpendAlerter } from "./campaign/spend-alert.ts";
import { DEFAULT_HOST } from "./config.ts";
import { createPurgeJob, type PurgeJob, type PurgeOptions } from "./data/purge.ts";
import { createRetentionJob, type RetentionJob, type RetentionOptions } from "./data/retention.ts";
import { type Db, openDb } from "./db/db.ts";
import { createBeaconRecorder } from "./detect/beacon.ts";
import { createDetector, type Detector } from "./detect/detector.ts";
import { createIntegrityRecorder } from "./detect/integrity.ts";
import { type ComparisonJob, type ComparisonOptions, createComparisonJob } from "./exposure/comparison.ts";
import { createIncidentQueue } from "./exposure/match.ts";
import {
  ADDRESS_KEY_FILE,
  ATTESTATION_KEY_FILE,
  AUDIT_KEY_FILE,
  GUARD_CONFIG_KEY_FILE,
  SIGNING_KEY_FILE,
  USAGE_SALTS_FILE,
} from "./key-files.ts";
import { consoleLogger, type Logger } from "./log.ts";
import { type AddressHasher, createAddressHasher } from "./mail/address-key.ts";
import { readSmtpSettings, type SmtpSettings, smtpSummary } from "./mail/settings.ts";
import { createSmtpMailer } from "./mail/smtp.ts";
import { createNotifier, DEFAULT_CONSOLE_URL, type EmailDeps, type Notifier } from "./notify/notifier.ts";
import type { PatchCatalog } from "./patches/catalog.ts";
import { createProbeConnect, type ProbeConnectOptions } from "./probe/connect.ts";
import { createProber, type Prober } from "./probe/runner.ts";
import { readProbeSettings } from "./probe/settings.ts";
import { provisionProbeTenant } from "./probe/tenant.ts";
import { createHttpProbeTransport, type HttpProbeOptions } from "./probe/transport.ts";
import { PROBE_TRIM_EVERY_MS, trimProbeTenant } from "./probe/trim.ts";
import { type Authorize, createAuthorize } from "./prove/authorize.ts";
import { type ProveDeps, proveNetwork } from "./prove/deps.ts";
import { createRecheckJob, type RecheckOptions } from "./prove/recheck.ts";
import { readPublicSignupSetting } from "./routes/organizations.ts";
import { readWebAuthnConfig, type WebAuthnConfig } from "./routes/passkeys.ts";
import { createSigner, type Signer } from "./signer.ts";
import { createSloService, type SloService } from "./slo/service.ts";
import { type OpsSettings, readOpsSettings } from "./slo/settings.ts";
import { markAlertAnnounced, setSpendCaps, spendOperatorState } from "./stores/spend.ts";
import {
  createSystemOrganizations,
  listSystemOrganizationIds,
  type SystemOrganizations,
} from "./stores/system-organizations.ts";
import { createOpsFanout, type OpsFanout } from "./switches/fanout.ts";
import { createReminderDelivery, createSafeModeReminders, type SafeModeReminders } from "./switches/reminder.ts";
import { createUsageSalts, type UsageSalts } from "./usage/salts.ts";

export interface Listening {
  server: Server;
  host: string;
  port: number;
  /** `http://<host>:<port>`, with the port the operating system actually bound. */
  url: string;
}

/** Serves an app over HTTP. `port: 0` binds a free port; the result says which. */
export function listen(
  app: { fetch: (request: Request) => Response | Promise<Response> },
  options: { host?: string; port?: number } = {},
): Promise<Listening> {
  const host = options.host ?? DEFAULT_HOST;
  return new Promise((resolve, reject) => {
    const server = serve({ fetch: app.fetch, hostname: host, port: options.port ?? 0 }, (info: AddressInfo) => {
      const authority = info.family === "IPv6" ? `[${info.address}]` : info.address;
      resolve({ server, host, port: info.port, url: `http://${authority}:${info.port}` });
    }) as Server;
    server.once("error", reject);
  });
}

export interface StartApiOptions {
  /** Default 127.0.0.1. */
  host?: string;
  /** Default 0: a free port. */
  port?: number;
  /** The PGlite data directory. Without it the database lives in memory and is gone on close. */
  dataDir?: string;
  /** A PostgreSQL server instead of PGlite (slice 28a). `dataDir` then only locates the secret key files. */
  databaseUrl?: string;
  /** `AR_ACCEPT_NEWER_DATABASE` (slice 64): the newest migration of the database that this version does not have. */
  acceptNewerDatabase?: string;
  /**
   * Signs Policy Bundles. Default: the key of `signing-key.json` beside the data directory, created on
   * the first start; without a data directory, a key in memory that is gone on close.
   */
  signer?: Signer;
  /**
   * Signs Attestation Tokens. Default: the key set of `attestation-keys.json` beside the data directory, created on
   * the first start and rotated daily; without a data directory, a set in memory that is gone on close.
   */
  attestation?: AttestationKeys;
  /**
   * Signs the audit chain heads (slice 18a). Default: the key of `audit-key.json` beside the data directory, created
   * on the first start; without a data directory, a key in memory. A key of its own: never the Policy signing key.
   */
  auditSigner?: Signer;
  /**
   * Signs the Guard configuration of the attestation challenge (slice 18i, D-204). Default: the key of
   * `guard-config-key.json` beside the data directory, created on the first start; without a data directory, a key in
   * memory. A key of its own purpose.
   */
  guardConfigSigner?: Signer;
  logger?: Logger;
  heartbeatMs?: number;
  now?: () => Date;
  /** How long `close()` waits for requests in flight before it cuts their connections. Default 2,000 ms. */
  shutdownGraceMs?: number;
  /**
   * Allows `http:` and loopback, private and link-local addresses as alert channel URLs: for local development
   * and tests only. Default: true when the environment variable `AR_ALLOW_PRIVATE_ALERT_URLS` is `1`.
   */
  allowPrivateAlertUrls?: boolean;
  /** The Console's base URL for links in alerts. Default: `AR_CONSOLE_URL`, else `http://127.0.0.1:3000`. */
  consoleUrl?: string;
  /** The wait after a failed first alert attempt; it doubles after each further one. Default 1,000 ms. */
  alertBackoffMs?: number;
  /**
   * The SMTP account of email alerts (slice 06b). Default: the `AR_SMTP_*` environment variables, all or none (a
   * partial set fails the start, naming the missing variable); `null`: no email. Never logged beyond host, port and
   * TLS mode.
   */
  smtp?: SmtpSettings | null;
  /** Tests: a mailer and sender used instead of an SMTP client built from `smtp`. */
  email?: EmailDeps;
  /**
   * Slice 24a: where sign-in codes go and the daily cap. Default: the SMTP account's mailer when there is one, else
   * the development sink when `AR_AUTH_DEV_CODES=1` (refused in production), else none (sign-in answers 503); the
   * cap of `AR_AUTH_CODES_PER_DAY`.
   */
  signIn?: SignInDeps;
  /**
   * Slice 24c3: whether the unauthenticated `POST /v1/organizations` answers. Default: `AR_PUBLIC_ORGANIZATIONS=1`
   * opens it; otherwise it is closed. The release gate's tools open it for the Organization they make.
   */
  publicOrganizations?: boolean;
  /** Slice 24b: the relying party for passkeys. Default: `AR_WEBAUTHN_RP_ID` and `AR_WEBAUTHN_ORIGIN`. */
  webauthn?: WebAuthnConfig | undefined;
  /** Slice 61: see `AppDeps.trustedProxies`; default from `AR_TRUSTED_PROXIES`. */
  trustedProxies?: TrustedProxies | undefined;
  /** Slice 24e: see `AppDeps.requirePasskeys`; default from `AR_REQUIRE_PASSKEYS=1`. */
  requirePasskeys?: boolean | undefined;
  /** The Virtual patch catalog (slice 20). Default: `PATCH_CATALOG`; tests pass a fixture catalog. */
  patches?: PatchCatalog;
  /**
   * The network seams of Prove (slice 14). Default: node:dns and the guarded HTTPS fetcher without its test-only
   * option. Tests pass stand-ins, or the guarded fetcher pointed at a local TLS server.
   */
  prove?: ProveDeps;
  /** Settings of the daily re-check of Verified Targets (timer, jitter, concurrency). Default: `RECHECK_DEFAULTS`. */
  recheck?: Omit<RecheckOptions, "db" | "network" | "now" | "logger">;
  /** The Reverse Assessment engine (slice 12a). Default: `packages/prove` with its stand-in agent (D-067). */
  assessor?: Assessor;
  /** Settings of the Assessment runner (concurrency, tier budgets, grace, expiry interval). Default: `RUNNER_DEFAULTS`. */
  assessments?: Omit<AssessmentRunnerOptions, "db" | "assessor" | "now" | "logger">;
  /** Settings of the daily purge of deleted Organizations (slice 18b). Default: `PURGE_DEFAULTS`. */
  purge?: Omit<PurgeOptions, "db" | "signer" | "now" | "logger">;
  /** Settings of the job that compares after an import of the advisories (slice 65). Default: `COMPARISON_DEFAULTS`. */
  comparison?: Omit<ComparisonOptions, "db" | "now" | "logger" | "notifier">;
  /** Settings of the daily retention job (slice 18c). Default: `RETENTION_DEFAULTS`. */
  retention?: Omit<RetentionOptions, "db" | "now" | "logger" | "usageSalts">;
  /**
   * The operator settings (slice 18d): the token of `GET /v1/ops/slo` and `GET /metrics`, and the burn alerts'
   * webhook. Default: `AR_OPS_TOKEN`, `AR_OPS_WEBHOOK_URL` and `AR_OPS_WEBHOOK_SECRET`; an invalid value fails the
   * start, naming the variable.
   */
  ops?: OpsSettings;
  /**
   * Pentest Campaigns (slice 15a). `enabled`: default true only when the environment variable `AR_PROVE_CAMPAIGNS` is
   * `1`; otherwise none can be created or started. `testing` and `engine` are for tests only: no environment variable
   * and no request field sets them (a local TLS target with a test CA; a scripted engine in place of the worker).
   */
  campaigns?: {
    enabled?: boolean;
    /**
     * The engine of new Campaigns (slice 52). Default: what `AR_PROVE_ENGINE` names, the scanner without it. The model
     * engine is not chosen here: it has its own conditions (slice 15b).
     */
    creates?: "scanner" | "stand-in";
    testing?: CampaignTesting;
    engine?: CampaignEngineRunner;
    /** With a scripted `engine` only (tests): the probes that script may send. Default: the stand-in's catalog. */
    probes?: readonly CampaignCatalogProbe[];
    /**
     * Tests only (slice 15b, D-175): the sandbox wrapper of engine children — another one, or none (null) as on a
     * host without one. No environment variable and no request field sets it.
     */
    sandboxWrapper?: NetworkDenyWrapper | null;
    /**
     * Tests only (slice 15b, step A): runs the model engine against a fake provider on a loopback address. No
     * environment variable and no request field sets it; without it no environment turns the model engine on in
     * this step (the spend controls are step C). The key is read from `AR_PROVE_MODEL_KEY` either way, and deleted.
     */
    model?: ModelEngineTesting;
    /**
     * Step D, the evaluation command only (tests/e2e/eval): the model engine against the real provider. No
     * environment variable and no request sets it.
     */
    evaluation?: { key: string };
    /** Step D, the evaluation command: told of every settled model call (numbers and fixed words; no model text). */
    onModelCall?: (call: SettledCall) => void;
    /** Step D, the evaluation command (D-189): bits and fixed words about each model Campaign; no model text. */
    modelObserver?: CampaignModelObserver;
  };
  /**
   * The synthetic probes (slice 18g). `enabled`: default true only when the environment variable `AR_PROBES` is `1`
   * (any value but unset, empty, `0` or `1` fails the start). The rest is for tests only — no environment variable sets
   * it: the interval and the delay before the first cycle, and shorter timers for the probe's Shield.
   */
  probes?: {
    enabled?: boolean;
    everyMs?: number;
    /** How often the probe Organization is trimmed (slice 28d); default six hours. */
    trimEveryMs?: number;
    startDelayMs?: number;
    shield?: HttpProbeOptions["shield"];
    /** In place of the real transport (HTTP to this API, a Shield, a loopback server). */
    open?: ProbeConnectOptions["open"];
  };
}

export interface RunningApi extends Listening {
  app: ReturnType<typeof createApp>;
  db: Db;
  bus: EventBus;
  signer: Signer;
  /** The attestation key set (public halves via `attestationKeys()`). */
  attestation: AttestationKeys;
  /** Delivers alerts of newly opened Incidents. */
  notifier: Notifier;
  /**
   * The authorization check every test must pass (slice 14; slice 15 calls it before any traffic): the
   * Organization's verified targets and current signed Rules of Engagement against the request.
   */
  authorize: Authorize;
  /** The Assessment runner (slice 12a): started with the server, stopped on close. */
  assessments: AssessmentRunner;
  /** The Campaign runner (slice 15a): started with the server, stopped on close. */
  campaigns: CampaignRunner;
  /** The model engine (slice 15b): its state and, while it is on, its broker. Stopped on close. */
  modelEngine: ModelEngine;
  /** The daily purge of Organizations past their deletion grace (slice 18b): started with the server, flushed on close. */
  purge: PurgeJob;
  /** The daily retention job (slice 18c): started with the server, flushed on close. */
  retention: RetentionJob;
  /** Compares after an import of the advisories (slice 65): started with the server, flushed on close. */
  comparison: ComparisonJob;
  /** The SLO recorder and its minute job (slice 18d): started with the server, flushed last on close. */
  slo: SloService;
  /** The synthetic probes (slice 18g): started with the server, stopped first on close. Null when they are off. */
  probes: Prober | null;
  /**
   * The fan-out of global switches to the Organizations' chains (slice 18i, step C): resumed at start (a fan-out the
   * last process left pending), kicked after each global switch, flushed on close.
   */
  opsFanout: OpsFanout;
  /** The daily safe-mode reminder (slice 18i, step C; D-200): started with the server, flushed on close. */
  reminders: SafeModeReminders;
  /**
   * Waits until every Event, beacon report and integrity report that has been answered so far is judged and its
   * Detection written. For a client with a clock of its own (the detection replay, slice 33a).
   */
  judged(): Promise<void>;
  /**
   * Ends live streams, stops accepting connections, waits for requests in flight, stops the Detector and the Prove re-check and waits
   * for their and the Clone Beacon's writes, drains the alert queue (bounded), then closes the database.
   */
  close(): Promise<void>;
}

// The names of the secret files beside the data directory live in key-files.ts (the backup tool reads them too).
export {
  ADDRESS_KEY_FILE,
  ATTESTATION_KEY_FILE,
  AUDIT_KEY_FILE,
  GUARD_CONFIG_KEY_FILE,
  SIGNING_KEY_FILE,
  USAGE_SALTS_FILE,
};

/** Opens the database, builds the app and listens: the whole API in one call, for `main.ts` and for tests. */
export async function startApi(options: StartApiOptions = {}): Promise<RunningApi> {
  // SIGUSR1 never opens this process's inspector (slice 15b, step A review, H-1): any process of the same user can
  // send it, and an inspector runs code in the process that holds the signing keys and the database.
  refuseInspectorSignal();
  const { dataDir } = options;
  const logger = options.logger ?? consoleLogger;
  // Read before anything opens: a partial SMTP set fails the start with the name of the missing variable.
  const smtp = options.smtp === undefined ? readSmtpSettings(process.env) : options.smtp;
  // Likewise the operator settings: a short AR_OPS_TOKEN fails the start (slice 18d).
  const ops = options.ops ?? readOpsSettings(process.env);
  // Slice 24a: the sign-in settings (development codes refused in production).
  const signInSettings = readSignInSettings(process.env);
  // Slice 24c3: the public signup route, closed unless opened (a bad value fails the start).
  const publicOrganizations = options.publicOrganizations ?? readPublicSignupSetting(process.env);
  // Slice 61: whose word about a client's address is believed. Printed, because `attached` depends on the machine.
  const trustedProxies =
    options.trustedProxies ?? parseTrustedProxies(process.env.AR_TRUSTED_PROXIES, networkInterfaces());
  if (trustedProxies.peers.length > 0) {
    logger.info(`trusted proxies: ${trustedProxies.peers.map(({ cidr }) => cidr).join(", ")}`);
    // `attached` alone, with nothing but this machine in it: a pod with an address of its own, a public network.
    const alone = ({ version, prefix, cidr }: ParsedCidr) =>
      cidr === "127.0.0.0/8" || prefix === (version === 4 ? 32 : 128);
    if (trustedProxies.hops.length === 0 && trustedProxies.peers.every(alone)) {
      logger.warn(
        "AR_TRUSTED_PROXIES: `attached` found no private network beside loopback, so visitors behind a proxy on another machine count as one. Name the proxy's network",
      );
    }
  }
  // And the probes' switch (slice 18g): a value that is neither on nor off fails the start.
  const probesEnabled = options.probes?.enabled ?? readProbeSettings(process.env).enabled;
  const email: EmailDeps | undefined =
    options.email ??
    (smtp === null
      ? undefined
      : {
          mailer: createSmtpMailer({ settings: smtp }),
          sender: smtp.from,
          ...(smtp.confirmationsPerDay === undefined ? {} : { confirmationsPerDay: smtp.confirmationsPerDay }),
        });
  if (smtp !== null && options.email === undefined) logger.info(`email alerts on: ${smtpSummary(smtp)}`);
  const db = await openDb({
    ...(dataDir === undefined || options.databaseUrl !== undefined ? {} : { dataDir }),
    ...(options.databaseUrl === undefined ? {} : { databaseUrl: options.databaseUrl }),
    acceptNewer: options.acceptNewerDatabase,
    warn: (line) => logger.warn(line),
  });
  let signer: Signer;
  let auditSigner: Signer;
  let guardConfigSigner: Signer;
  let attestation: AttestationKeys;
  let addressHasher: AddressHasher;
  let usageSalts: UsageSalts;
  try {
    // After the database: its lock makes this process the only one that can create or rewrite the key files.
    signer =
      options.signer ?? createSigner(dataDir === undefined ? {} : { file: join(dirname(dataDir), SIGNING_KEY_FILE) });
    auditSigner =
      options.auditSigner ??
      createSigner(dataDir === undefined ? {} : { file: join(dirname(dataDir), AUDIT_KEY_FILE) });
    guardConfigSigner =
      options.guardConfigSigner ??
      createSigner(dataDir === undefined ? {} : { file: join(dirname(dataDir), GUARD_CONFIG_KEY_FILE) });
    attestation =
      options.attestation ??
      createAttestationKeys({
        ...(dataDir === undefined ? {} : { file: join(dirname(dataDir), ATTESTATION_KEY_FILE) }),
        ...(options.now === undefined ? {} : { now: options.now }),
        logger,
      });
    addressHasher = createAddressHasher(
      dataDir === undefined ? {} : { file: join(dirname(dataDir), ADDRESS_KEY_FILE) },
    );
    usageSalts = createUsageSalts(dataDir === undefined ? {} : { file: join(dirname(dataDir), USAGE_SALTS_FILE) });
  } catch (error) {
    await db.close();
    throw error;
  }
  // Slice 18g (D-116): the Organizations the API itself owns, in memory: their requests and Events feed no SLI but
  // the prober's own two measurements, and the Detector does not look at them.
  let systemOrganizations: SystemOrganizations;
  try {
    systemOrganizations = createSystemOrganizations(await db.owner((q) => listSystemOrganizationIds(q)));
  } catch (error) {
    await db.close();
    throw error;
  }
  const bus = createEventBus();
  const shutdown = new AbortController();
  // Slice 18d: every feed writes to one recorder; the job flushes it each minute and evaluates the burn alerts.
  const slo = createSloService({ db, now: options.now, logger, webhook: ops.webhook });
  const allowPrivateAlertUrls = options.allowPrivateAlertUrls ?? process.env.AR_ALLOW_PRIVATE_ALERT_URLS === "1";
  const notifier = createNotifier({
    db,
    now: options.now,
    allowPrivate: allowPrivateAlertUrls,
    consoleUrl: options.consoleUrl ?? (process.env.AR_CONSOLE_URL || DEFAULT_CONSOLE_URL),
    backoffMs: options.alertBackoffMs,
    logger,
    email,
    slo: slo.recorder,
  });
  const beacon = createBeaconRecorder({ db, notifier, now: options.now, logger });
  const integrity = createIntegrityRecorder({ db, notifier, now: options.now, logger });
  const exposureIncidents = createIncidentQueue({ db, notifier, logger });
  // Slice 18i, step C: the fan-out of global switches; started (resumed) once the server listens.
  const opsFanout = createOpsFanout({ db, now: options.now, logger });
  // The Detector is made once the server listens; until then a publish tells nobody.
  let detector: Detector | undefined;
  const deps: AppDeps = {
    db,
    bus,
    onPolicyPublished: (policy) => detector?.policyPublished(policy),
    signer,
    auditSigner,
    guardConfigSigner,
    attestation,
    shutdown: shutdown.signal,
    notifier,
    beacon,
    integrity,
    exposureIncidents,
    allowPrivateAlertUrls,
    slo,
    systemOrganizations,
    opsFanout,
  };
  deps.publicOrganizations = publicOrganizations;
  deps.trustedProxies = trustedProxies;
  deps.webauthn = options.webauthn ?? readWebAuthnConfig(process.env);
  deps.requirePasskeys = options.requirePasskeys ?? process.env.AR_REQUIRE_PASSKEYS === "1";
  if (deps.requirePasskeys && deps.webauthn === undefined) {
    logger.warn("AR_REQUIRE_PASSKEYS=1 is ignored: passkeys need AR_WEBAUTHN_RP_ID and AR_WEBAUTHN_ORIGIN");
  }
  if (publicOrganizations) {
    logger.warn(
      "public sign-up is open (AR_PUBLIC_ORGANIZATIONS=1): anyone who can reach the API can make an Organization",
    );
  }
  if (ops.token !== null) deps.opsToken = ops.token;
  if (ops.vitalsToken !== null && ops.vitalsToken !== undefined) deps.vitalsToken = ops.vitalsToken;
  if (email !== undefined) deps.email = email;
  deps.signIn = options.signIn ?? {
    sink:
      email !== undefined
        ? smtpCodeSink(email, logger, options.now)
        : signInSettings.devCodes
          ? devCodeSink()
          : undefined,
    codesPerDay: signInSettings.codesPerDay,
    codesPerAddressPerDay: signInSettings.codesPerAddressPerDay,
    codesPerClientPerDay: signInSettings.codesPerClientPerDay,
  };
  if (options.signIn === undefined) {
    if (email !== undefined) logger.info("sign-in codes by email: on");
    else if (signInSettings.devCodes)
      logger.warn("sign-in codes printed on standard error (AR_AUTH_DEV_CODES=1): development only");
    else logger.info("sign-in by email: off (no SMTP settings); admin keys still work");
  }
  deps.addressHasher = addressHasher;
  deps.usageSalts = usageSalts;
  const network = proveNetwork(options.prove);
  deps.prove = network;
  if (options.logger !== undefined) deps.logger = options.logger;
  if (options.heartbeatMs !== undefined) deps.heartbeatMs = options.heartbeatMs;
  if (options.now !== undefined) deps.now = options.now;
  if (options.patches !== undefined) deps.patches = options.patches;
  const assessor = options.assessor ?? proveAssessor();
  const assessments = createAssessmentRunner({
    ...options.assessments,
    db,
    assessor,
    now: options.now,
    logger,
    slo: slo.recorder,
  });
  deps.assessor = assessor;
  deps.assessments = assessments;
  // Slice 15a: off unless AR_PROVE_CAMPAIGNS=1. The test-only transport option comes from `options` alone.
  const authorize = createAuthorize({ db, now: options.now });
  const campaignsEnabled = options.campaigns?.enabled ?? process.env[CAMPAIGNS_VARIABLE] === "1";
  // Slice 15b: the model engine. Whatever it comes to, the key variable is deleted from this process's environment
  // here; where the engine is on, the broker — and only the broker — was given the key.
  // Whether engine children run inside the operating system's sandbox on this host: tested once, here, when
  // Campaigns are on (D-175; step B review, M4 — campaign/sandbox.ts). The stand-in runs either way: through the
  // wrapper wherever there is one, under Node's permission model alone where there is none. The operator is told
  // which — here in the log and on GET /v1/ops/prove. The model engine runs only on a proof.
  const wrapperOverride =
    options.campaigns?.sandboxWrapper !== undefined
      ? options.campaigns.sandboxWrapper
      : options.campaigns?.model?.wrapper;
  const proof = campaignsEnabled ? await proveEngineSandbox({ wrapper: wrapperOverride }) : null;
  const denial: NetworkDenial | null =
    proof === null ? null : { denied: proof.sandboxed, reason: proof.reason as NetworkDenial["reason"] };
  const sandbox: EngineSandbox =
    proof === null
      ? { state: "not_tested", sandboxed: false, reason: "not_tested" }
      : { state: proof.state, sandboxed: proof.sandboxed, reason: proof.reason, wrapper: wrapperOverride };
  if (proof?.state === "no_wrapper") {
    logger.warn(
      `campaign engine children run WITHOUT an operating-system sandbox on this host (${proof.reason}): the stand-in runs under Node's permission model alone; the model engine stays off`,
    );
  } else if (proof?.state === "wrapper_unproven") {
    logger.warn(
      `the operating-system sandbox of campaign engine children is NOT PROVEN on this host (${proof.reason}): the stand-in still runs inside it; the model engine stays off`,
    );
  }
  let modelEngine: ModelEngine;
  // The durable state of model spending, read before anything could be called: the operator's switch, an anomaly no
  // operator has cleared, and a level of the month's cap that was reached and never announced (a crash in between).
  const spendMonthNow = spendMonth((options.now ?? (() => new Date()))());
  const spendAtStart = await db.tx("none", (q) => spendOperatorState(q, spendMonthNow));
  try {
    modelEngine = await startModelEngine({
      env: process.env,
      campaignsEnabled,
      sandbox: denial ?? undefined,
      testing: options.campaigns?.model,
      evaluation: options.campaigns?.evaluation,
      logger,
      now: options.now,
      disabled: spendAtStart.modelDisabled,
      tripped: spendAtStart.modelTripped,
    });
    // The caps the ledger enforces are the database's, written here by its owner from this start's configuration
    // (0 where the model engine is not selected): nothing that runs as the request role can raise one.
    const caps = modelEngine.spend();
    await db.owner((q) =>
      setSpendCaps(q, {
        campaignCapMicro: caps.campaignCapMicro,
        monthCapMicro: caps.monthCapMicro,
        lifetimeCapMicro: caps.lifetimeCapMicro,
      }),
    );
  } catch (error) {
    await db.close();
    throw error;
  }
  // Slice 15b, step C: the operator hears of the month's model spending at 50, 80 and 100 per cent of its cap.
  const spendAlerter = createSpendAlerter({ webhook: ops.webhook, logger, now: options.now });
  /** Tells the operator, then records that it was told: a level is announced again after a crash in between. */
  const announce = (alert: SpendAlert): void => {
    spendAlerter.alert(alert);
    void db
      .tx("none", (q) => markAlertAnnounced(q, alert.month, alert.level))
      .catch((error: unknown) => logger.warn(`spend alert not recorded ${(error as Error).name}`));
  };
  if (spendAtStart.alertLevel !== 0 && spendAtStart.alertLevel > spendAtStart.announcedLevel) {
    announce({
      level: spendAtStart.alertLevel,
      month: spendMonthNow,
      monthMicro: spendAtStart.monthMicro,
      capMicro: spendAtStart.monthCapMicro,
    });
  }
  const campaigns = createCampaignRunner({
    db,
    enabled: campaignsEnabled,
    model: modelEngine,
    creates:
      (options.campaigns?.creates ?? campaignEngineChoice(process.env[MODEL_ENGINE_VARIABLES.engine])) === "stand-in"
        ? STAND_IN_ENGINE
        : SCANNER_ENGINE,
    spendAlert: announce,
    onModelCall: options.campaigns?.onModelCall,
    modelObserver: options.campaigns?.modelObserver,
    sandbox,
    resolver: network.resolver,
    authorize,
    now: options.now,
    logger,
    engine: options.campaigns?.engine,
    probes: options.campaigns?.probes,
    testing: options.campaigns?.testing,
  });
  deps.campaigns = campaigns;
  const app = createApp(deps);

  let listening: Listening;
  try {
    listening = await listen(app, { host: options.host ?? DEFAULT_HOST, port: options.port ?? 0 });
  } catch (error) {
    await modelEngine.stop();
    await db.close();
    throw error;
  }
  const { server } = listening;
  const graceMs = options.shutdownGraceMs ?? 2_000;
  // Started once the server listens: a failed start leaves nothing subscribed.
  const started = createDetector({
    db,
    bus,
    notifier,
    now: options.now,
    logger,
    patches: options.patches,
    slo: slo.recorder,
    isSystemOrganization: (organizationId) => systemOrganizations.has(organizationId),
  });
  detector = started;
  const stopDetector = started.start();
  const recheck = createRecheckJob({ ...options.recheck, db, network, now: options.now, logger });
  const stopRecheck = recheck.start();
  const purge = createPurgeJob({
    ...options.purge,
    db,
    signer: auditSigner,
    now: options.now,
    logger,
    // What the process still holds of a purged Organization in memory goes with it.
    onPurged: (organizationId) => {
      started.forget(organizationId);
      beacon.forget(organizationId);
      integrity.forget(organizationId);
      options.purge?.onPurged?.(organizationId);
    },
  });
  const stopPurge = purge.start();
  const retention = createRetentionJob({ ...options.retention, db, now: options.now, logger, usageSalts });
  const stopRetention = retention.start();
  // Slice 65: an import of the advisories runs in a process of its own; this compares and alerts when one finished.
  const comparison = createComparisonJob({ ...options.comparison, db, notifier, now: options.now, logger });
  const stopComparison = comparison.start();
  const stopSlo = slo.start();
  // Slice 18i, step C: a fan-out the last process left pending is completed now, in the background (D-205); and the
  // daily reminder of safe modes that have held 24 hours (D-200).
  opsFanout.kick();
  const reminderDelivery = createReminderDelivery({ webhook: ops.webhook, logger, now: options.now, notifier });
  const reminders = createSafeModeReminders({ db, remind: reminderDelivery.remind, now: options.now, logger });
  const stopReminders = reminders.start();
  // Fails the Assessments a previous process left running, then takes the queued ones.
  await assessments.start();
  // Campaigns a previous process left running become interrupted and are never resumed; queued ones are taken again.
  await campaigns.start();

  // Slice 18g: off unless AR_PROBES=1. The prober reaches this API through its own listening address only, with the
  // keys of its own Organization, which it finds or creates at its first cycle (a failure there is a failed cycle,
  // logged and tried again, not a failed start).
  let probes: Prober | null = null;
  // Slice 28d: what the probe Organization stores is bounded: trimmed when it is provisioned and every few hours.
  let probeTenant: Awaited<ReturnType<typeof provisionProbeTenant>> | undefined;
  let trimTimer: ReturnType<typeof setInterval> | undefined;
  if (probesEnabled) {
    // A wildcard bind is reached through the loopback address.
    const endpoint = ["0.0.0.0", "::", "[::]"].includes(listening.host)
      ? `http://127.0.0.1:${listening.port}`
      : listening.url;
    const prober = createProber({
      // The probe's Organization is provisioned once per process; after a failure only the transport is opened again
      // (review F1). It is known as a system Organization before its first request is sent (D-116).
      connect: createProbeConnect({
        provision: async () => {
          const tenant = await provisionProbeTenant({ db, now: options.now });
          probeTenant = tenant;
          await trimProbeTenant({ db, tenant, now: options.now }).catch((error: unknown) =>
            logger.warn(`probe trim failed: ${error instanceof Error ? error.message : String(error)}`),
          );
          return tenant;
        },
        register: (organizationId) => systemOrganizations.add(organizationId),
        open:
          options.probes?.open ??
          ((tenant, signal) =>
            createHttpProbeTransport(
              { endpoint, tenant, policyPublicKey: signer.publicKey, logger, shield: options.probes?.shield },
              signal,
            )),
      }),
      slo: slo.recorder,
      logger,
      now: options.now,
      everyMs: options.probes?.everyMs,
      startDelayMs: options.probes?.startDelayMs,
    });
    slo.attachProbes(() => prober.status());
    const trim = (): void => {
      if (probeTenant === undefined) return;
      trimProbeTenant({ db, tenant: probeTenant, now: options.now }).catch((error: unknown) =>
        logger.warn(`probe trim failed: ${error instanceof Error ? error.message : String(error)}`),
      );
    };
    trimTimer = setInterval(trim, options.probes?.trimEveryMs ?? PROBE_TRIM_EVERY_MS);
    trimTimer.unref();
    prober.start();
    probes = prober;
    logger.info(
      `probes on: one cycle every ${prober.status().interval_s} s, inside this API instance against one Shield of its own`,
    );
  }

  let closing: Promise<void> | undefined;
  const stop = async (): Promise<void> => {
    // 0. The prober first: it is a client of this server. Its cycle in flight is cut (no sample), its Shield flushes
    // and closes, and its connections go, before the server stops accepting.
    if (trimTimer !== undefined) clearInterval(trimTimer);
    await probes?.stop();
    // 1. Live streams return, so their responses end. 2. No new connections. 3. Idle keep-alive sockets
    // are swept while requests in flight finish; whatever is left after the grace period is cut.
    shutdown.abort();
    await new Promise<void>((resolve) => {
      const sweep = setInterval(() => server.closeIdleConnections(), 20);
      const force = setTimeout(() => server.closeAllConnections(), graceMs);
      server.close(() => {
        clearInterval(sweep);
        clearTimeout(force);
        resolve();
      });
      server.closeIdleConnections();
    });
    // 4. No Event or beacon report arrives any more: the Detector stops, and both finish their writes, which may
    // queue alerts. 5. The alert queue drains (bounded wait), then the database closes.
    stopDetector();
    stopRecheck();
    stopPurge();
    stopRetention();
    stopComparison();
    stopReminders();
    // The fan-out ends at its next target (review L3); what is left is completed at the next start.
    opsFanout.stop();
    stopSlo();
    // Running Assessments are aborted and recorded as failed (interrupted) while the database is still open.
    await assessments.stop();
    // Running Campaigns are cut (request in flight, engine) and recorded as interrupted.
    await campaigns.stop();
    // The broker goes last of the two: no model call is in flight any more.
    await modelEngine.stop();
    await spendAlerter.flush();
    await recheck.flush();
    await purge.flush();
    await retention.flush();
    await comparison.flush();
    await reminders.flush();
    await reminderDelivery.flush();
    await opsFanout.flush();
    await started.flush();
    await beacon.flush();
    await integrity.flush();
    await exposureIncidents.flush();
    await notifier.drain();
    // Last before the database closes: the minute in progress, and every SLI the steps above recorded.
    await slo.flush();
    await db.close();
  };

  return {
    ...listening,
    app,
    db,
    bus,
    signer,
    attestation,
    notifier,
    authorize,
    assessments,
    campaigns,
    modelEngine,
    purge,
    retention,
    comparison,
    slo,
    probes,
    opsFanout,
    reminders,
    async judged() {
      await started.flush();
      await beacon.flush();
      await integrity.flush();
    },
    close() {
      closing ??= stop();
      return closing;
    },
  };
}
