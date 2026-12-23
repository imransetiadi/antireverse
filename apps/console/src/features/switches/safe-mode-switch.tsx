"use client";

import { AUDIT_LIMITS, type Environment } from "@antireverse/protocol";
import { useActionState } from "react";
import { type SwitchChangeState, setSafeModeAction } from "@/app/actions.ts";
import { Input } from "@/components/input.tsx";
import { SubmitButton } from "@/components/submit-button.tsx";
import { t } from "@/lib/t.ts";
import type { AppEnvironmentSafeMode } from "./describe.ts";

const FORM = "flex flex-col gap-3 rounded-card border border-border-strong p-3";

/** What the switch's confirmation states before it is thrown; null when it could not be read. */
export interface SafeModeCounts {
  rules: number;
  patches: number | null;
  containments: number | null;
}

const errorOf = (state: SwitchChangeState, path: string): string | undefined =>
  state?.errors.find((error) => error.path === path)?.message;

function FormError({ state }: { state: SwitchChangeState }) {
  const message = errorOf(state, "");
  return message ? (
    <p role="alert" className="body-5 text-sev-critical-text">
      {message}
    </p>
  ) : null;
}

function Reason({ id, state }: { id: string; state: SwitchChangeState }) {
  return (
    <div className="max-w-xl">
      <Input
        id={id}
        name="reason"
        label={t("safeMode.reason")}
        help={t("safeMode.reason.help")}
        error={errorOf(state, "reason")}
        required
        aria-required="true"
        maxLength={AUDIT_LIMITS.reasonMax}
        autoComplete="off"
        defaultValue={state?.reason ?? ""}
      />
    </div>
  );
}

const plural = (count: number, one: Parameters<typeof t>[0], many: Parameters<typeof t>[0]): string =>
  count === 1 ? t(one) : t(many, { count });

/** "N enforced Rules and M enforced virtual patches will only observe; K Containment blocks still block." */
function effectText(counts: SafeModeCounts): string {
  return t("safeMode.effect", {
    rules: plural(counts.rules, "safeMode.effect.rule", "safeMode.effect.rules"),
    patches:
      counts.patches === null
        ? t("safeMode.effect.unknown.patches")
        : plural(counts.patches, "safeMode.effect.patch", "safeMode.effect.patches"),
    containments:
      counts.containments === null
        ? t("safeMode.effect.unknown.containments")
        : plural(counts.containments, "safeMode.effect.containment", "safeMode.effect.containments"),
  });
}

interface SafeModeSwitchProps {
  appId: string;
  appName: string;
  environment: Environment;
  state: AppEnvironmentSafeMode;
  counts: SafeModeCounts;
}

/**
 * The App safe-mode switch of one App Environment (slice 18i, step F), on its Policy page. Off: a confirmation, opened
 * in the page without JavaScript (a disclosure), that names the App and the Environment and states what will only
 * observe and what still blocks; the Environment typed and a reason. On and held by the Organization: the lift with a
 * reason. Held by the operator (its own throw, or global safe mode): who can lift it, and no lift.
 */
export function SafeModeSwitch({ appId, appName, environment, state, counts }: SafeModeSwitchProps) {
  const [onState, onAction] = useActionState(setSafeModeAction, null);
  const [offState, offAction] = useActionState(setSafeModeAction, null);
  const own = state.own;
  const heldByOperator = own?.held_by === "operator";

  let status: string;
  if (state.scope === null) status = t("safeMode.off");
  else if (state.scope === "global") status = t("safeMode.on.global");
  else status = t(state.scope === "both" ? "safeMode.on.both" : "safeMode.on.app", { environment });

  return (
    <div className="flex flex-col gap-3" data-testid="safe-mode-switch" data-scope={state.scope ?? "off"}>
      <p className="body-4 text-fg" data-testid="safe-mode-status">
        {status}
      </p>
      {heldByOperator || state.scope === "global" ? (
        <p data-testid="safe-mode-held" className="body-5 text-fg-muted">
          {t(heldByOperator ? "safeMode.held.operator" : "safeMode.held.global")}
        </p>
      ) : null}

      {own === null ? (
        <details data-testid="safe-mode-confirm" className={FORM} open={onState !== null}>
          <summary className="cursor-pointer heading-6 text-fg">{t("safeMode.turnOn")}</summary>
          <form action={onAction} className="mt-3 flex flex-col gap-3">
            <input type="hidden" name="appId" value={appId} />
            <input type="hidden" name="environment" value={environment} />
            <input type="hidden" name="on" value="true" />
            <p className="heading-6 text-fg">{t("safeMode.question", { app: appName, environment })}</p>
            <p className="body-4 text-sev-medium">{effectText(counts)}</p>
            <FormError state={onState} />
            <div className="max-w-md">
              <Input
                id="safe-mode-typed"
                name="typedEnvironment"
                label={t("safeMode.typed", { environment })}
                error={errorOf(onState, "typedEnvironment")}
                required
                aria-required="true"
                pattern={environment}
                data-ask-again=""
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                mono
              />
            </div>
            <Reason id="safe-mode-on-reason" state={onState} />
            <div>
              <SubmitButton variant="destructive" pendingLabel={t("safeMode.sending")}>
                {t("safeMode.submit.on")}
              </SubmitButton>
            </div>
          </form>
        </details>
      ) : null}

      {own !== null && !heldByOperator ? (
        <form action={offAction} data-testid="safe-mode-lift" className={FORM}>
          <input type="hidden" name="appId" value={appId} />
          <input type="hidden" name="environment" value={environment} />
          <input type="hidden" name="on" value="false" />
          <h3 className="heading-6">{t("safeMode.lift.title")}</h3>
          <p className="body-5 text-fg-muted">{t("safeMode.lift.help")}</p>
          <FormError state={offState} />
          <Reason id="safe-mode-off-reason" state={offState} />
          <div>
            <SubmitButton pendingLabel={t("safeMode.sending")}>{t("safeMode.submit.off")}</SubmitButton>
          </div>
        </form>
      ) : null}
    </div>
  );
}
