"use client";

import {
  AUDIT_LIMITS,
  CAMPAIGN_ACCOUNT_LIMITS,
  CAMPAIGN_ACCOUNT_NAMES,
  CAMPAIGN_ENDPOINTS_MAX,
  type CampaignAccountName,
  type CampaignEngine,
  type CampaignIntensity,
  campaignAuthorisationPhrase,
  campaignEngineKind,
  campaignNotice,
  campaignProductionPhrase,
  type RulesOfEngagementVersion,
  roeAccounts,
  roeQueries,
  STAND_IN_ENGINE,
  type Target,
} from "@antireverse/protocol";
import { Fragment, useActionState, useDeferredValue, useMemo, useState, useSyncExternalStore } from "react";
import { createCampaignAction, type NewCampaignValues } from "@/app/actions.ts";
import { Card } from "@/components/card.tsx";
import { ErrorSummary, fieldError, type SummaryError } from "@/components/error-summary.tsx";
import { Input, Textarea } from "@/components/input.tsx";
import { SubmitButton } from "@/components/submit-button.tsx";
import { windowText } from "@/features/prove/labels.ts";
import { roundOf } from "@/lib/action-round.ts";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";
import { CampaignNotice } from "./campaign-notice.tsx";
import {
  accountsEffect,
  campaignEffect,
  ENDPOINTS_TEXT_MAX,
  endpointsReadText,
  isAuthorization,
  offeredIntensities,
  schemeOf,
} from "./labels.ts";

const IDS = {
  target: "campaign-target",
  intensity: "campaign-intensity",
  endpoints: "campaign-endpoints",
  accounts: "campaign-accounts",
  confirm: "campaign-confirm",
  staging: "campaign-staging",
  productionConfirm: "campaign-production-confirm",
  modelProcessing: "campaign-model-processing",
  reason: "campaign-reason",
} as const;

const CHOICE = "inline-flex min-h-8 cursor-pointer items-center gap-2 pointer-coarse:min-h-12";
const BOX = "size-4 accent-primary";
const LEGEND = "title-4 text-fg";
const HELP = "body-5 text-fg-muted";
const ERROR = "body-5 text-sev-critical-text";
// The production phrase follows the declaration by these rules, without script: out of sight until production is
// chosen; after a refusal that names it (when nothing is chosen again yet), in sight until staging is.
const PRODUCTION_HIDDEN = "hidden group-has-[input[name=declaration][value=production]:checked]/launch:flex";
const PRODUCTION_SHOWN = "flex group-has-[input[name=declaration][value=staging]:checked]/launch:hidden";

/** The names of the headers that most targets sign in with, offered while one is typed. */
const SIGN_IN_HEADERS = ["Authorization", "Cookie", "X-API-Key"];

/** The two fields of a test account: their names in the form, and their ids. */
const accountFields = (name: CampaignAccountName) => {
  const lower = name.toLowerCase();
  return {
    header: { name: `account_${lower}_header`, id: `campaign-account-${lower}-header` },
    value: { name: `account_${lower}_value`, id: `campaign-account-${lower}-value` },
    missing: `account_${lower}_missing`,
  };
};

function FieldsetError({ id, message }: { id: string; message: string | undefined }) {
  return message ? (
    <p id={`${id}-error`} data-testid={`${id}-error`} className={ERROR}>
      {message}
    </p>
  ) : null;
}

const described = (id: string, error: string | undefined): string =>
  [error ? `${id}-error` : null, `${id}-help`].filter(Boolean).join(" ");

const never = () => () => {};
/** False in the page the server sends and until script runs: then nothing on the page can follow a choice. */
const useScript = (): boolean =>
  useSyncExternalStore(
    never,
    () => true,
    () => false,
  );

interface AccountProps {
  name: CampaignAccountName;
  /** The header as it is typed now. */
  header: string;
  onHeader: (header: string) => void;
  /** It was given before, and neither field could be given back. */
  missing: boolean;
  errors: readonly SummaryError[];
}

/**
 * One test account (slice 55): the header that signs in, and its value. The value is never in the page's state and
 * never refilled; only whether it looks like a token without its scheme is.
 */
function AccountFields({ name, header, onHeader, missing, errors }: AccountProps) {
  const fields = accountFields(name);
  const [value, setValue] = useState<"" | "bare" | "whole">("");
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className={LEGEND}>{t("campaign.new.accounts.name", { name })}</legend>
      {missing ? <input type="hidden" name={fields.missing} value="1" /> : null}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Input
          id={fields.header.id}
          name={fields.header.name}
          label={t("campaign.new.accounts.header", { name })}
          help={t("campaign.new.accounts.header.help")}
          error={fieldError(errors, fields.header.name)}
          list="campaign-account-headers"
          maxLength={CAMPAIGN_ACCOUNT_LIMITS.headerMax}
          autoComplete="off"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          defaultValue={header}
          onChange={(event) => onHeader(event.currentTarget.value)}
          mono
        />
        <Input
          id={fields.value.id}
          name={fields.value.name}
          type="password"
          label={t("campaign.new.accounts.value", { name })}
          help={t("campaign.new.accounts.value.help")}
          hint={value === "bare" && isAuthorization(header) ? t("campaign.new.accounts.scheme") : undefined}
          error={fieldError(errors, fields.value.name)}
          data-ask-again=""
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => setValue(schemeOf(event.currentTarget.value))}
          mono
        />
      </div>
    </fieldset>
  );
}

interface FormProps {
  /** The targets a Campaign can be launched against: verified and in the scope of `rules`. At least one. */
  targets: readonly Target[];
  /** The current Rules of Engagement, which the Campaign is bound to. */
  rules: RulesOfEngagementVersion;
  /** The engine a new Campaign runs with, and the provider of the model engine (slice 15b). Absent: the stand-in. */
  engine?: CampaignEngine | undefined;
  provider?: string | undefined;
}

interface FieldsProps extends FormProps {
  values: NewCampaignValues;
  errors: readonly SummaryError[];
  reason: string;
  engine?: CampaignEngine | undefined;
  provider?: string | undefined;
}

// Mounted anew after every refusal (see `key` below), so that the refilled values are its starting state. The phrase
// and the staging declaration are never refilled: both are made again for every attempt.
function Fields({ targets, rules, values, errors, reason, engine = STAND_IN_ENGINE, provider }: FieldsProps) {
  const kind = campaignEngineKind(engine);
  // Where the service runs the model engine, the form says so and asks for the consent it needs (slice 15b).
  const model = kind === "model" ? engine : null;
  const intensities = offeredIntensities(rules.intensity);
  const [targetId, setTargetId] = useState(
    targets.some((target) => target.id === values.target) ? values.target : (targets[0]?.id ?? ""),
  );
  const [intensity, setIntensity] = useState<CampaignIntensity>(
    intensities.find((level) => level === values.intensity) ?? intensities[0] ?? "passive",
  );
  // Slice 27: what the creator declares the target to be; nothing is preselected.
  const [declaration, setDeclaration] = useState<"" | "staging" | "production">("");
  // What is typed as the list, for the line that says what was read of it. Read after the keystroke is shown.
  const [typed, setTyped] = useState(values.endpoints);
  const settled = useDeferredValue(typed);
  // Slice 55: the headers of the test accounts, for the notice and the hints that follow them.
  const [headers, setHeaders] = useState<readonly string[]>(values.accounts?.headers ?? ["", ""]);
  const missing = values.accounts?.missing ?? [];
  const signsIn = kind === "scanner" && roeAccounts(rules) === "allowed";
  const error = (path: string) => fieldError(errors, path);
  const script = useScript();
  const chosen = targets.find((target) => target.id === targetId);
  // Whose phrase to show beside a field: the chosen target's. Without script the page cannot know which that is, so
  // with several targets it shows every one's, or points to where they are listed (slice 27b).
  const phrased = script || targets.length === 1 ? targets.filter((target) => target === chosen) : targets;
  const signedAt = formatDateTime(rules.signed_at);
  const host = chosen?.host ?? "";
  const read = useMemo(() => (kind === "scanner" ? endpointsReadText(settled, host) : null), [kind, settled, host]);

  return (
    <>
      <fieldset
        id={IDS.target}
        aria-describedby={described(IDS.target, error("target"))}
        className="flex flex-col gap-2"
      >
        <legend className={LEGEND}>{t("campaign.new.target")}</legend>
        {targets.map((target) => (
          <div key={target.id} className="flex flex-col">
            <label className={`${CHOICE} code-2`}>
              <input
                type="radio"
                name="target"
                value={target.id}
                checked={targetId === target.id}
                onChange={() => setTargetId(target.id)}
                aria-describedby={`campaign-phrase-${target.id}`}
                className={BOX}
              />
              {target.host}
            </label>
            <p id={`campaign-phrase-${target.id}`} className={`${HELP} ps-6`}>
              {t("campaign.new.target.phrase")}{" "}
              <code data-testid="campaign-phrase" data-target-id={target.id} className="code-3 text-fg">
                {campaignAuthorisationPhrase(target.host)}
              </code>
            </p>
          </div>
        ))}
        <p id={`${IDS.target}-help`} className={HELP}>
          {t("campaign.new.target.help")}
        </p>
        <FieldsetError id={IDS.target} message={error("target")} />
      </fieldset>

      <fieldset
        id={IDS.intensity}
        aria-describedby={described(IDS.intensity, error("intensity"))}
        className="flex flex-col gap-2"
      >
        <legend className={LEGEND}>{t("campaign.new.intensity")}</legend>
        <div className="flex flex-wrap gap-x-4">
          {intensities.map((level) => (
            <label key={level} className={`${CHOICE} code-2`}>
              <input
                type="radio"
                name="intensity"
                value={level}
                checked={intensity === level}
                onChange={() => setIntensity(level)}
                className={BOX}
              />
              {level}
            </label>
          ))}
        </div>
        <p id={`${IDS.intensity}-help`} className={HELP}>
          {t("campaign.new.intensity.help", { intensity: intensities.at(-1) ?? "passive" })}
        </p>
        <FieldsetError id={IDS.intensity} message={error("intensity")} />
      </fieldset>

      {kind === "scanner" ? (
        <div className="flex flex-col gap-2">
          <Textarea
            id={IDS.endpoints}
            name="endpoints"
            label={t("campaign.new.endpoints")}
            help={t("campaign.new.endpoints.help", { max: CAMPAIGN_ENDPOINTS_MAX })}
            error={error("endpoints")}
            rows={6}
            // The browser cuts a longer text at this length; the action refuses one that is this long.
            maxLength={ENDPOINTS_TEXT_MAX}
            placeholder={"/v1/orders/1\n/v1/search?q=shoes"}
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            defaultValue={values.endpoints}
            onChange={(event) => setTyped(event.currentTarget.value)}
            mono
          />
          {script && read !== null ? (
            <p role="status" data-testid="campaign-endpoints-read" className="body-5 text-fg">
              {read}
            </p>
          ) : null}
          {roeQueries(rules) === "allowed" ? null : (
            <p data-testid="campaign-endpoints-queries" className={HELP}>
              {t("campaign.new.endpoints.noQueries")}
            </p>
          )}
        </div>
      ) : null}

      {signsIn ? (
        <fieldset
          id={IDS.accounts}
          aria-describedby={described(IDS.accounts, undefined)}
          className="flex flex-col gap-3"
        >
          <legend className={LEGEND}>{t("campaign.new.accounts")}</legend>
          <p id={`${IDS.accounts}-help`} data-testid={`${IDS.accounts}-help`} className={HELP}>
            {t("campaign.new.accounts.help")}
          </p>
          {missing.length > 0 || values.accounts?.again ? (
            <p data-testid="campaign-accounts-again" className="body-5 text-fg">
              {missing.length === 0
                ? t("campaign.new.accounts.again")
                : missing.map((name) => t("campaign.new.accounts.missing", { name })).join(" ")}
            </p>
          ) : null}
          <datalist id="campaign-account-headers">
            {SIGN_IN_HEADERS.map((header) => (
              <option key={header} value={header} />
            ))}
          </datalist>
          {CAMPAIGN_ACCOUNT_NAMES.map((name, index) => (
            <AccountFields
              key={name}
              name={name}
              header={headers[index] ?? ""}
              onHeader={(typed) => setHeaders((all) => all.map((each, at) => (at === index ? typed : each)))}
              missing={missing.includes(name)}
              errors={errors}
            />
          ))}
        </fieldset>
      ) : kind === "scanner" ? (
        <p data-testid="campaign-accounts-not-allowed" className={HELP}>
          {t("campaign.new.accounts.notAllowed")}
        </p>
      ) : null}

      <section aria-labelledby="campaign-rules-title" className="flex flex-col gap-2">
        <h2 id="campaign-rules-title" className="heading-6">
          {t("campaign.new.rules.title")}
        </h2>
        <Card>
          <dl data-testid="campaign-rules" data-roe-id={rules.id} className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="flex flex-col gap-1">
              <dt className="caption-1 text-fg-muted">{t("campaign.new.rules.window")}</dt>
              <dd data-testid="campaign-rules-window" className="body-4">
                {windowText(rules.window)}
              </dd>
            </div>
            <div className="flex flex-col gap-1">
              <dt className="caption-1 text-fg-muted">{t("campaign.new.rules.intensity")}</dt>
              <dd data-testid="campaign-rules-intensity" className="code-2">
                {rules.intensity}
              </dd>
            </div>
            <div className="flex flex-col gap-1">
              <dt className="caption-1 text-fg-muted">{t("campaign.new.rules.exclusions")}</dt>
              <dd>
                {rules.exclusions.length === 0 ? (
                  <span className="body-5 text-fg-muted">{t("roe.exclusions.none")}</span>
                ) : (
                  <ul className="flex list-none flex-col gap-1 code-3 break-all">
                    {rules.exclusions.map((path) => (
                      <li key={path} data-testid="campaign-rules-exclusion">
                        {path}
                      </li>
                    ))}
                  </ul>
                )}
              </dd>
            </div>
            <div className="flex flex-col gap-1">
              <dt className="caption-1 text-fg-muted">{t("campaign.fact.rules")}</dt>
              <dd className="flex flex-col gap-1">
                <span className="code-3 break-all">{rules.id}</span>
                <span className="body-5 text-fg-muted">{t("campaign.new.rules.signed", { time: signedAt.text })}</span>
              </dd>
            </div>
          </dl>
        </Card>
        <p className={HELP}>{t("campaign.new.rules.note")}</p>
      </section>

      <section aria-labelledby="campaign-effect-title" className="flex flex-col gap-2">
        <h2 id="campaign-effect-title" className="heading-6">
          {t("campaign.new.effect.title")}
        </h2>
        <p data-testid="campaign-effect" className="body-4 text-fg">
          {campaignEffect(engine)}
        </p>
        {signsIn ? (
          <p data-testid="campaign-effect-accounts" className="body-4 text-fg">
            {accountsEffect()}
          </p>
        ) : null}
        <CampaignNotice
          engine={engine}
          notice={campaignNotice(engine, signsIn && headers.some((header) => header.trim() !== ""))}
        />
      </section>

      <section
        aria-labelledby="campaign-authorise-title"
        className="group/launch flex flex-col gap-3 rounded-card border border-border-strong p-3"
      >
        <h2 id="campaign-authorise-title" className="heading-6">
          {t("campaign.new.authorise.title")}
        </h2>
        <p className="body-4 text-fg">
          {t("campaign.new.authorise.lead")}{" "}
          {phrased.length === 1 && phrased[0] ? (
            <code data-testid="campaign-phrase-current" className="code-2 text-fg">
              {campaignAuthorisationPhrase(phrased[0].host)}
            </code>
          ) : (
            t("campaign.new.authorise.listed")
          )}
        </p>
        <div className="max-w-md">
          <Input
            id={IDS.confirm}
            name="confirm"
            label={t("campaign.new.confirm")}
            error={error("confirm")}
            data-ask-again=""
            required
            aria-required="true"
            maxLength={300}
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            mono
          />
        </div>
        <fieldset
          id={IDS.staging}
          aria-describedby={described(IDS.staging, error("staging"))}
          className="flex flex-col gap-2"
        >
          <legend className={LEGEND}>{t("campaign.new.declaration")}</legend>
          <div className="flex flex-wrap gap-x-4">
            <label className={`${CHOICE} text-fg`}>
              <input
                type="radio"
                name="declaration"
                value="staging"
                data-ask-again=""
                required
                checked={declaration === "staging"}
                onChange={() => setDeclaration("staging")}
                className={BOX}
              />
              {t("campaign.new.declaration.staging")}
            </label>
            <label className={`${CHOICE} text-fg`}>
              <input
                type="radio"
                name="declaration"
                value="production"
                data-ask-again=""
                required
                checked={declaration === "production"}
                onChange={() => setDeclaration("production")}
                className={BOX}
              />
              {t("campaign.new.declaration.production")}
            </label>
          </div>
          <p id={`${IDS.staging}-help`} className={HELP}>
            {t("campaign.new.staging.help")}
          </p>
          <FieldsetError id={IDS.staging} message={error("staging")} />
        </fieldset>
        <div
          className={`max-w-md flex-col gap-2 ${error("production_confirm") ? PRODUCTION_SHOWN : PRODUCTION_HIDDEN}`}
          data-testid="campaign-production"
        >
          <p className="body-4 text-fg">
            {t(phrased.length === 1 ? "campaign.new.production.lead" : "campaign.new.production.listed")}
            {phrased.map((target) => (
              <Fragment key={target.id}>
                {" "}
                <code data-testid="campaign-production-phrase" className="code-2 inline-block text-fg">
                  {campaignProductionPhrase(target.host)}
                </code>
              </Fragment>
            ))}
          </p>
          <Input
            id={IDS.productionConfirm}
            name="production_confirm"
            label={t("campaign.new.production.confirm")}
            help={t("campaign.new.production.confirm.help")}
            error={error("production_confirm")}
            data-ask-again=""
            required={declaration === "production"}
            maxLength={300}
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            mono
          />
        </div>
        {model === null ? null : (
          <div className="flex flex-col gap-1">
            <label className={`${CHOICE} title-4 text-fg`}>
              <input
                id={IDS.modelProcessing}
                type="checkbox"
                name="model_processing"
                value="on"
                data-ask-again=""
                required
                aria-required="true"
                aria-invalid={error("model_processing") ? true : undefined}
                aria-describedby={described(IDS.modelProcessing, error("model_processing"))}
                className={BOX}
              />
              {t("campaign.new.modelProcessing", { provider: provider ?? "" })}
            </label>
            <p id={`${IDS.modelProcessing}-help`} data-testid="campaign-model-processing-help" className={HELP}>
              {t("campaign.new.modelProcessing.help", { provider: provider ?? "", model: model.model })}
            </p>
            <FieldsetError id={IDS.modelProcessing} message={error("model_processing")} />
          </div>
        )}
        <div className="max-w-xl">
          <Input
            id={IDS.reason}
            name="reason"
            label={t("reason.label")}
            help={t("reason.help")}
            error={error("reason")}
            required
            aria-required="true"
            maxLength={AUDIT_LIMITS.reasonMax}
            autoComplete="off"
            defaultValue={reason}
          />
        </div>
        <div>
          <SubmitButton pendingLabel={t("campaign.new.submitting")} data-testid="campaign-launch">
            {t("campaign.new.submit")}
          </SubmitButton>
        </div>
      </section>
    </>
  );
}

/**
 * Launches a Campaign: a target (only those given: verified, in scope), an intensity no higher than the signed one
 * and never full, the Rules of Engagement that apply, the effect in numbers, the typed phrase of the chosen target,
 * the staging declaration and a reason. Each target shows its own phrase, and the production phrase follows the
 * declaration by a style rule, so the form works without client-side JavaScript; the browser holds the submit back
 * while the phrase, the declaration or the reason is missing, and the Server Action checks everything again. A refusal
 * keeps the target, the intensity, the listed endpoints, the headers of the test accounts (never their values) and the
 * reason.
 */
export function NewCampaignForm({ targets, rules, engine, provider }: FormProps) {
  const [state, formAction] = useActionState(createCampaignAction, null);
  const errors = state?.errors ?? [];
  const fields = {
    target: { id: IDS.target, label: t("campaign.new.target") },
    intensity: { id: IDS.intensity, label: t("campaign.new.intensity") },
    endpoints: { id: IDS.endpoints, label: t("campaign.new.endpoints") },
    confirm: { id: IDS.confirm, label: t("campaign.new.confirm") },
    staging: { id: IDS.staging, label: t("campaign.new.declaration") },
    production_confirm: { id: IDS.productionConfirm, label: t("campaign.new.production.confirm") },
    model_processing: {
      id: IDS.modelProcessing,
      label: t("campaign.new.modelProcessing", { provider: provider ?? "" }),
    },
    ...Object.fromEntries(
      CAMPAIGN_ACCOUNT_NAMES.flatMap((name) => {
        const { header, value } = accountFields(name);
        return [
          [header.name, { id: header.id, label: t("campaign.new.accounts.header", { name }) }],
          [value.name, { id: value.id, label: t("campaign.new.accounts.value", { name }) }],
        ];
      }),
    ),
    reason: { id: IDS.reason, label: t("reason.label") },
  };
  return (
    <form action={formAction} className="flex max-w-2xl flex-col gap-6">
      <ErrorSummary errors={errors} fields={fields} />
      <Fields
        key={roundOf(state)}
        targets={targets}
        rules={rules}
        values={state?.values ?? { target: "", intensity: "", endpoints: "" }}
        errors={errors}
        reason={state?.reason ?? ""}
        engine={engine}
        provider={provider}
      />
    </form>
  );
}
