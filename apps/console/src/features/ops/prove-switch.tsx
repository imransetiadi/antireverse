"use client";

import { formatUsdCents, type ProveOperatorState } from "@antireverse/protocol";
import { useActionState } from "react";
import { type OpsProveState, proveSwitchAction } from "@/app/ops/actions.ts";
import { Icon } from "@/components/icons.tsx";
import { Input } from "@/components/input.tsx";
import { SubmitButton } from "@/components/submit-button.tsx";
import { formatDateTime } from "@/lib/format.ts";
import type { OpsProveDone } from "@/lib/routes.ts";
import { type MessageKey, t } from "@/lib/t.ts";

/** The length the API allows a reason (`ProveOperatorRequestSchema`). */
const REASON_MAX = 500;
/** The shape of an Organization id, as an input pattern. */
const ORGANIZATION_PATTERN = "org_[0-9a-f]{24}";

const FACT = "flex flex-col gap-1 rounded-card border border-border bg-surface p-3";
const FORM = "flex flex-col gap-3 rounded-card border border-border-strong p-3";

/** A number per action state, so that every answer mounts the fields anew with what was typed. */
const rounds = new WeakMap<object, number>();
let lastRound = 0;
function roundOf(state: object | null): number {
  if (state === null) return 0;
  let round = rounds.get(state);
  if (round === undefined) {
    lastRound += 1;
    round = lastRound;
    rounds.set(state, round);
  }
  return round;
}

const errorOf = (state: OpsProveState, path: "" | "reason" | "organization"): string | undefined =>
  state?.errors.find((error) => error.path === path)?.message;

function FormError({ state }: { state: OpsProveState }) {
  const message = errorOf(state, "");
  return message ? (
    <p role="alert" className="body-5 text-sev-critical-text">
      {message}
    </p>
  ) : null;
}

function ReasonField({ id, state }: { id: string; state: OpsProveState }) {
  return (
    <div className="max-w-xl">
      <Input
        id={id}
        name="reason"
        label={t("ops.prove.reason")}
        help={t("ops.prove.reason.help")}
        error={errorOf(state, "reason")}
        required
        aria-required="true"
        maxLength={REASON_MAX}
        autoComplete="off"
        defaultValue={state?.values.reason ?? ""}
      />
    </div>
  );
}

/** What the last change did, said once after it. */
function doneText(done: { change: OpsProveDone; stopped?: number | undefined }): string {
  const stopped = done.stopped ?? 0;
  if (done.change === "kill") return t("ops.prove.done.kill", { stopped });
  if (done.change === "suspend") return t("ops.prove.done.suspend", { stopped });
  if (done.change === "model-disable") return t("ops.prove.done.model-disable", { stopped });
  if (done.change === "model-enable") return t("ops.prove.done.model-enable");
  return t(done.change === "enable" ? "ops.prove.done.enable" : "ops.prove.done.resume");
}

/** Why the model engine is off, in words. A reason this Console does not know is shown as the API gave it. */
const MODEL_REASON: Readonly<Record<string, MessageKey>> = {
  campaigns_disabled: "ops.model.reason.campaigns_disabled",
  model_missing: "ops.model.reason.model_missing",
  price_missing: "ops.model.reason.price_missing",
  price_stale: "ops.model.reason.price_stale",
  spend_cap_unset: "ops.model.reason.spend_cap_unset",
  spend_cap_order: "ops.model.reason.spend_cap_order",
  key_missing: "ops.model.reason.key_missing",
  evaluation_only: "ops.model.reason.evaluation_only",
  network_denial_unproven: "ops.model.reason.network_denial_unproven",
  broker_not_started: "ops.model.reason.broker_not_started",
  broker_exited: "ops.model.reason.broker_exited",
  model_disabled: "ops.model.reason.model_disabled",
  spend_anomaly: "ops.model.reason.spend_anomaly",
  broker_ceiling: "ops.model.reason.broker_ceiling",
};

/** What happened to the model switches, in words. */
const EVENT_LABEL: Readonly<Record<"trip" | "clear" | "disable" | "enable", MessageKey>> = {
  trip: "ops.model.events.trip",
  clear: "ops.model.events.clear",
  disable: "ops.model.events.disable",
  enable: "ops.model.events.enable",
};

function modelEngineText(engine: NonNullable<ProveOperatorState["model_engine"]>): string {
  if (engine.on) return t("ops.model.engine.on", { model: engine.model ?? "" });
  const reason = engine.reason ?? "";
  const key = Object.hasOwn(MODEL_REASON, reason) ? MODEL_REASON[reason] : undefined;
  return t("ops.model.engine.off", { reason: key === undefined ? reason : t(key) });
}

/** Micro-dollars as dollars to the cent, rounded up. An amount the API should never send is shown as nothing. */
function usd(microUsd: number): string {
  return Number.isSafeInteger(microUsd) && microUsd >= 0 ? formatUsdCents(microUsd) : "";
}

/**
 * Model spending (slice 15b, step C), where the service selected the model engine: whether the engine is on and why
 * not, the month against the operator's cap, what is reserved for calls in flight, the cap of one Campaign, the date
 * of the price table, the month by Organization, and the model switch with its required reason.
 */
function ModelSpending({
  state,
  formState,
  action,
}: {
  state: ProveOperatorState;
  formState: OpsProveState;
  action: (formData: FormData) => void;
}) {
  const engine = state.model_engine;
  const spend = state.model_spend;
  if (engine === undefined || !engine.selected || spend === undefined) return null;
  const disabledAt = spend.model_disabled_at === null ? null : formatDateTime(spend.model_disabled_at);
  return (
    <section data-testid="prove-model" aria-labelledby="prove-model-title" className="flex flex-col gap-3">
      <h3 id="prove-model-title" className="heading-5">
        {t("ops.model.title")}
      </h3>
      <p className="max-w-3xl body-5 text-fg-muted">{t("ops.model.lead")}</p>
      <dl className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
        <div className={`${FACT} md:col-span-2 lg:col-span-3`}>
          <dt className="body-4 text-fg-muted">{t("ops.model.engine")}</dt>
          <dd data-testid="prove-model-engine" data-on={engine.on} className="body-4 text-fg">
            {modelEngineText(engine)}
          </dd>
        </div>
        <div className={`${FACT} md:col-span-2`}>
          <dt className="body-4 text-fg-muted">{t("ops.model.month")}</dt>
          <dd data-testid="prove-model-month" className="body-4 text-fg tabular-nums">
            {t("ops.model.month.value", {
              spent: usd(spend.month_micro_usd),
              cap: usd(spend.month_cap_micro_usd),
              month: spend.month,
            })}
          </dd>
          {spend.alert_level === 0 ? null : (
            <dd data-testid="prove-model-alert" className="body-5 text-sev-medium">
              {t("ops.model.alert", { level: spend.alert_level })}
            </dd>
          )}
        </div>
        <div className={`${FACT} md:col-span-2 lg:col-span-3`}>
          <dt className="body-4 text-fg-muted">{t("ops.model.lifetime")}</dt>
          <dd data-testid="prove-model-lifetime" className="body-4 text-fg tabular-nums">
            {t("ops.model.lifetime.value", {
              spent: usd(spend.lifetime_micro_usd),
              cap: usd(spend.lifetime_cap_micro_usd),
            })}
          </dd>
        </div>
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.model.unsettled")}</dt>
          <dd data-testid="prove-model-unsettled" className="body-4 text-fg tabular-nums">
            {t("ops.model.usd", { amount: usd(spend.unsettled_micro_usd) })}
          </dd>
        </div>
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.model.campaignCap")}</dt>
          <dd data-testid="prove-model-campaign-cap" className="body-4 text-fg tabular-nums">
            {t("ops.model.usd", { amount: usd(spend.campaign_cap_micro_usd) })}
          </dd>
        </div>
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.model.price")}</dt>
          <dd data-testid="prove-model-price" className="body-4 text-fg tabular-nums">
            {spend.price_as_of ?? t("ops.model.price.none")}
          </dd>
        </div>
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.model.switch")}</dt>
          <dd
            data-testid="prove-model-switch"
            data-disabled={spend.model_disabled}
            className={`inline-flex items-center gap-1 body-4 ${spend.model_disabled ? "text-sev-critical-text" : "text-fg"}`}
          >
            <Icon name={spend.model_disabled ? "prohibit" : "check"} />
            {spend.model_disabled
              ? t("ops.model.switch.off", { time: disabledAt?.text ?? "" })
              : t("ops.model.switch.on")}
          </dd>
        </div>
        <div className={`${FACT} md:col-span-2 lg:col-span-3`}>
          <dt className="body-4 text-fg-muted">{t("ops.model.organizations")}</dt>
          <dd data-testid="prove-model-organizations">
            {spend.organizations.length === 0 ? (
              <span className="body-4 text-fg">{t("ops.model.organizations.none")}</span>
            ) : (
              <ul className="flex list-none flex-col gap-1">
                {spend.organizations.map((entry) => (
                  <li key={entry.organization_id} className="flex flex-wrap gap-2 body-4 text-fg">
                    <code className="code-3">{entry.organization_id}</code>
                    <span className="tabular-nums">{t("ops.model.usd", { amount: usd(entry.micro_usd) })}</span>
                  </li>
                ))}
              </ul>
            )}
          </dd>
        </div>
        {spend.events === undefined ? null : (
          <div className={`${FACT} md:col-span-2 lg:col-span-3`}>
            <dt className="body-4 text-fg-muted">{t("ops.model.events")}</dt>
            <dd data-testid="prove-model-events">
              {spend.events.length === 0 ? (
                <span className="body-4 text-fg">{t("ops.model.events.none")}</span>
              ) : (
                <ul className="flex list-none flex-col gap-1">
                  {spend.events.map((event) => (
                    // The reason is an operator's or the ledger's text: shown as text only.
                    <li key={`${event.at}:${event.kind}:${event.reason}`} className="break-words body-5 text-fg">
                      {t("ops.model.events.row", {
                        time: formatDateTime(event.at).text,
                        what: t(EVENT_LABEL[event.kind]),
                        reason: event.reason,
                      })}
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </div>
        )}
      </dl>
      <form action={action} data-testid="prove-model-form" className={FORM}>
        <h4 className="heading-6">{t(spend.model_disabled ? "ops.model.enable.title" : "ops.model.disable.title")}</h4>
        <p className="max-w-3xl body-5 text-fg-muted">
          {t(spend.model_disabled ? "ops.model.enable.help" : "ops.model.disable.help")}
        </p>
        <FormError state={formState} />
        <ReasonField key={roundOf(formState)} id="prove-model-reason" state={formState} />
        <div>
          {spend.model_disabled ? (
            <SubmitButton name="change" value="model-enable" pendingLabel={t("ops.prove.sending")}>
              {t("ops.model.enable.submit")}
            </SubmitButton>
          ) : (
            <SubmitButton
              name="change"
              value="model-disable"
              variant="destructive"
              pendingLabel={t("ops.prove.sending")}
            >
              {t("ops.model.disable.submit")}
            </SubmitButton>
          )}
        </div>
      </form>
    </section>
  );
}

interface ProveSwitchProps {
  state: ProveOperatorState;
  /** The change that was just made, from the address. */
  done?: { change: OpsProveDone; stopped?: number | undefined } | undefined;
}

/**
 * The operator's switches of Pentest Campaigns (slice 15a): whether the service has them on, the kill switch, the
 * suspended Organizations and how many Campaigns are queued or running; Stop all (or Enable again once stopped), and
 * Suspend or Resume for one Organization by id. Every change needs a reason — the browser holds the submit back while
 * it is empty, and the Server Action checks it again — and each form posts without client-side JavaScript.
 */
export function ProveSwitch({ state, done }: ProveSwitchProps) {
  const [globalState, globalAction] = useActionState(proveSwitchAction, null);
  const [organizationState, organizationAction] = useActionState(proveSwitchAction, null);
  const [modelState, modelAction] = useActionState(proveSwitchAction, null);
  const killedAt = state.killed_at === null ? null : formatDateTime(state.killed_at);

  return (
    <div className="flex flex-col gap-4">
      {done ? (
        <p role="status" data-testid="prove-done" className="max-w-3xl rounded-card border border-border p-3">
          {doneText(done)}
        </p>
      ) : null}

      <dl className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.prove.enabled")}</dt>
          <dd data-testid="prove-enabled" data-enabled={state.enabled} className="body-4 text-fg">
            {t(state.enabled ? "ops.prove.enabled.on" : "ops.prove.enabled.off")}
          </dd>
        </div>
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.prove.killed")}</dt>
          <dd
            data-testid="prove-killed"
            data-killed={state.killed}
            className={`inline-flex items-center gap-1 body-4 ${state.killed ? "text-sev-critical-text" : "text-fg"}`}
          >
            <Icon name={state.killed ? "prohibit" : "check"} />
            {state.killed ? t("ops.prove.killed.on", { time: killedAt?.text ?? "" }) : t("ops.prove.killed.off")}
          </dd>
        </div>
        {state.engine_children?.state === undefined ? null : (
          <div className={`${FACT} md:col-span-2 lg:col-span-4`}>
            <dt className="body-4 text-fg-muted">{t("ops.prove.sandbox")}</dt>
            <dd data-testid="prove-sandbox" data-state={state.engine_children.state} className="body-4 text-fg">
              {t(`ops.prove.sandbox.${state.engine_children.state}`, {
                reason: state.engine_children.reason ?? "",
              })}
            </dd>
          </div>
        )}
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.prove.active")}</dt>
          <dd data-testid="prove-active" className="heading-3 text-fg tabular-nums">
            {state.active}
          </dd>
        </div>
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("ops.prove.suspended")}</dt>
          <dd data-testid="prove-suspended">
            {state.suspended.length === 0 ? (
              <span className="body-4 text-fg">{t("ops.prove.suspended.none")}</span>
            ) : (
              <ul className="flex list-none flex-col gap-1">
                {state.suspended.map((entry) => (
                  <li
                    key={entry.organization_id}
                    data-testid="prove-suspended-organization"
                    className="flex flex-col gap-0.5"
                  >
                    <span className="code-3 break-all text-fg">{entry.organization_id}</span>
                    <span className="body-5 text-fg-muted">
                      {t("ops.prove.suspended.since", { time: formatDateTime(entry.suspended_at).text })}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </dd>
        </div>
      </dl>

      <ModelSpending state={state} formState={modelState} action={modelAction} />

      <form action={globalAction} data-testid="prove-global-form" className={FORM}>
        <h3 className="heading-6">{t(state.killed ? "ops.prove.enable.title" : "ops.prove.kill.title")}</h3>
        <p className="max-w-3xl body-5 text-fg-muted">
          {t(state.killed ? "ops.prove.enable.help" : "ops.prove.kill.help")}
        </p>
        <FormError state={globalState} />
        <ReasonField key={roundOf(globalState)} id="prove-reason" state={globalState} />
        <div>
          {state.killed ? (
            <SubmitButton name="change" value="enable" pendingLabel={t("ops.prove.sending")}>
              {t("ops.prove.enable.submit")}
            </SubmitButton>
          ) : (
            <SubmitButton name="change" value="kill" variant="destructive" pendingLabel={t("ops.prove.sending")}>
              {t("ops.prove.kill.submit")}
            </SubmitButton>
          )}
        </div>
      </form>

      <form action={organizationAction} data-testid="prove-organization-form" className={FORM}>
        <h3 className="heading-6">{t("ops.prove.organization.title")}</h3>
        <p className="max-w-3xl body-5 text-fg-muted">{t("ops.prove.organization.help")}</p>
        <FormError state={organizationState} />
        <div key={roundOf(organizationState)} className="flex flex-col gap-3">
          <div className="max-w-md">
            <Input
              id="prove-organization"
              name="organization"
              label={t("ops.prove.organization.id")}
              error={errorOf(organizationState, "organization")}
              required
              aria-required="true"
              pattern={ORGANIZATION_PATTERN}
              autoComplete="off"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              defaultValue={organizationState?.values.organization ?? ""}
              mono
            />
          </div>
          <ReasonField id="prove-organization-reason" state={organizationState} />
        </div>
        <div className="flex flex-wrap gap-2">
          <SubmitButton name="change" value="suspend" variant="destructive" pendingLabel={t("ops.prove.sending")}>
            {t("ops.prove.suspend.submit")}
          </SubmitButton>
          <SubmitButton name="change" value="resume" variant="secondary" pendingLabel={t("ops.prove.sending")}>
            {t("ops.prove.resume.submit")}
          </SubmitButton>
        </div>
      </form>
    </div>
  );
}
