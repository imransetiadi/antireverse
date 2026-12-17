"use client";

import {
  AUDIT_LIMITS,
  GUARD_LEVELS,
  type GuardLevel,
  type OpsGuardState,
  type OpsSafeModeState,
} from "@antireverse/protocol";
import { useActionState, useState } from "react";
import { type OpsSwitchState, opsSwitchAction } from "@/app/ops/actions.ts";
import { Input } from "@/components/input.tsx";
import { SubmitButton } from "@/components/submit-button.tsx";
import { ALL_APPS } from "@/features/switches/describe.ts";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const CARD = "flex flex-col gap-3 rounded-card border border-border bg-surface p-3";
const FORM = "flex flex-col gap-3 rounded-card border border-border-strong p-3";

const errorOf = (state: OpsSwitchState, path: string): string | undefined =>
  state?.errors.find((error) => error.path === path)?.message;

function FormError({ state }: { state: OpsSwitchState }) {
  const message = errorOf(state, "");
  return message ? (
    <p role="alert" className="body-5 text-sev-critical-text">
      {message}
    </p>
  ) : null;
}

function Reason({ id, state }: { id: string; state: OpsSwitchState }) {
  return (
    <div className="max-w-xl">
      <Input
        id={id}
        name="reason"
        label={t("safeMode.reason")}
        help={t("ops.prove.reason.help")}
        error={errorOf(state, "reason")}
        required
        aria-required="true"
        maxLength={AUDIT_LIMITS.reasonMax}
        autoComplete="off"
        defaultValue={state?.values.reason ?? ""}
      />
    </div>
  );
}

function Typed({ id, state }: { id: string; state: OpsSwitchState }) {
  return (
    <div className="max-w-md">
      <Input
        id={id}
        name="typed"
        label={t("ops.safeMode.typed")}
        error={errorOf(state, "typed")}
        required
        aria-required="true"
        pattern={ALL_APPS}
        autoComplete="off"
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
      />
    </div>
  );
}

function Fanout({ pending, failures }: { pending: number; failures: number }) {
  return (
    <p data-testid="ops-fanout" className="body-5 text-fg-muted tabular-nums">
      {pending === 0 && failures === 0 ? t("ops.fanout.done") : t("ops.fanout", { pending, failures })}
    </p>
  );
}

/**
 * The operator's global kill switches on `/ops` (slice 18i, step F): global safe mode and the global Guard level, each
 * with its state, the fan-outs to the Organizations' chains still pending, and the change — a reason both ways, and
 * "all Apps" typed for a change that lowers protection everywhere. Each form posts without client-side JavaScript.
 */
export function GlobalSwitches({ safeMode, guard }: { safeMode: OpsSafeModeState; guard: OpsGuardState }) {
  const [safeState, safeAction] = useActionState(opsSwitchAction, null);
  const [guardState, guardAction] = useActionState(opsSwitchAction, null);
  const current: GuardLevel = guard.guard?.level ?? "on";
  const [level, setLevel] = useState<GuardLevel>(current);
  const on = safeMode.safe_mode !== null;

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
      <section data-testid="ops-safe-mode" aria-labelledby="ops-safe-mode-title" className={CARD}>
        <h3 id="ops-safe-mode-title" className="heading-5">
          {t("ops.safeMode.title")}
        </h3>
        {/* The reason is the operator's text: shown as text only. */}
        <p
          data-testid="ops-safe-mode-state"
          data-on={on}
          className={`break-words body-4 ${on ? "text-sev-medium" : "text-fg"}`}
        >
          {safeMode.safe_mode
            ? t("ops.safeMode.on", {
                time: formatDateTime(safeMode.safe_mode.since).text,
                reason: safeMode.safe_mode.reason,
              })
            : t("ops.safeMode.off")}
        </p>
        <Fanout pending={safeMode.fanout_pending} failures={safeMode.fanout_failures} />
        <form action={safeAction} data-testid="ops-safe-mode-form" className={FORM}>
          <input type="hidden" name="change" value={on ? "safe-mode-disable" : "safe-mode-enable"} />
          <p className="body-5 text-fg-muted">{t(on ? "ops.safeMode.disable.help" : "ops.safeMode.enable.help")}</p>
          <FormError state={safeState} />
          {on ? null : <Typed id="ops-safe-mode-typed" state={safeState} />}
          <Reason id="ops-safe-mode-reason" state={safeState} />
          <div>
            <SubmitButton variant={on ? "primary" : "destructive"} pendingLabel={t("ops.prove.sending")}>
              {t(on ? "ops.safeMode.submit.off" : "ops.safeMode.submit.on")}
            </SubmitButton>
          </div>
        </form>
      </section>

      <section data-testid="ops-guard" aria-labelledby="ops-guard-title" className={CARD}>
        <h3 id="ops-guard-title" className="heading-5">
          {t("ops.guard.title")}
        </h3>
        <p
          data-testid="ops-guard-level"
          data-level={current}
          className={`body-4 ${current === "on" ? "text-fg" : "text-sev-medium"}`}
        >
          {t(`switches.level.${current}`)}
        </p>
        {guard.guard ? (
          <p className="break-words body-5 text-fg-muted">
            {t("ops.guard.on", { time: formatDateTime(guard.guard.since).text, reason: guard.guard.reason })}
          </p>
        ) : null}
        <Fanout pending={guard.fanout_pending} failures={guard.fanout_failures} />
        <form action={guardAction} data-testid="ops-guard-form" className={FORM}>
          <input type="hidden" name="change" value="guard" />
          <p className="body-5 text-fg-muted">{t("ops.guard.help")}</p>
          <fieldset className="flex flex-col gap-1">
            <legend className="title-4 text-fg">{t("guard.change")}</legend>
            <div className="flex flex-wrap gap-x-4">
              {GUARD_LEVELS.map((option) => (
                <label
                  key={option}
                  className="inline-flex min-h-8 cursor-pointer items-center gap-2 body-4 pointer-coarse:min-h-12"
                >
                  <input
                    type="radio"
                    name="level"
                    value={option}
                    checked={level === option}
                    onChange={() => setLevel(option)}
                    className="size-4 accent-primary"
                  />
                  {t(`switches.level.${option}`)}
                </label>
              ))}
            </div>
          </fieldset>
          <FormError state={guardState} />
          {errorOf(guardState, "level") ? (
            <p role="alert" className="body-5 text-sev-critical-text">
              {errorOf(guardState, "level")}
            </p>
          ) : null}
          {level === "on" ? null : <Typed id="ops-guard-typed" state={guardState} />}
          <Reason id="ops-guard-reason" state={guardState} />
          <div>
            <SubmitButton pendingLabel={t("ops.prove.sending")}>{t("ops.guard.submit")}</SubmitButton>
          </div>
        </form>
      </section>
    </div>
  );
}
