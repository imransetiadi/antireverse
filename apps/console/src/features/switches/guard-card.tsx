"use client";

import {
  type AppGuardSwitch,
  AUDIT_LIMITS,
  type GlobalGuardSwitch,
  GUARD_LEVELS,
  type GuardLevel,
} from "@antireverse/protocol";
import { useActionState, useState } from "react";
import { type SwitchChangeState, setGuardSwitchAction } from "@/app/actions.ts";
import { Input } from "@/components/input.tsx";
import { SubmitButton } from "@/components/submit-button.tsx";
import { t } from "@/lib/t.ts";
import { sinceText } from "./describe.ts";

const FACT = "flex flex-col gap-1 rounded-card border border-border bg-surface p-3";
const FORM = "flex flex-col gap-3 rounded-card border border-border-strong p-3";
const STRICTNESS: Readonly<Record<GuardLevel, number>> = { on: 0, integrity_off: 1, off: 2 };

const errorOf = (state: SwitchChangeState, path: string): string | undefined =>
  state?.errors.find((error) => error.path === path)?.message;

interface GuardCardProps {
  appId: string;
  /** The App's own switch, null while on. */
  own: AppGuardSwitch | null;
  /** The global switch, null while on. */
  global: GlobalGuardSwitch | null;
  /** The time the ages are counted to; the render's by default. */
  now?: number | undefined;
}

/**
 * The App's Guard kill switch (slice 18i, step F): the level that applies (the stricter of the App's own and the
 * global one), who set the App's, since when and why, the global level when one is set, and the change — a level and
 * a required reason. A level the operator set on the App is the operator's to change (D-210): no form then.
 */
export function GuardCard({ appId, own, global, now = Date.now() }: GuardCardProps) {
  const [state, action] = useActionState(setGuardSwitchAction, null);
  const ownLevel: GuardLevel = own?.level ?? "on";
  const globalLevel: GuardLevel = global?.level ?? "on";
  const level = STRICTNESS[globalLevel] > STRICTNESS[ownLevel] ? globalLevel : ownLevel;
  const [chosen, setChosen] = useState<GuardLevel>(ownLevel);
  const heldByOperator = own?.held_by === "operator";

  return (
    <div data-testid="guard-card" className="flex flex-col gap-3">
      <dl className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className={FACT}>
          <dt className="body-4 text-fg-muted">{t("guard.level")}</dt>
          <dd
            data-testid="guard-level"
            data-level={level}
            className={`body-4 ${level === "on" ? "text-fg" : "text-sev-medium"}`}
          >
            {t(`switches.level.${level}`)}
          </dd>
          {/* The reason is a person's text: shown as text only. */}
          {own ? <dd className="body-5 text-fg-muted">{sinceText(own, now)}</dd> : null}
        </div>
        {global ? (
          <div className={FACT}>
            <dt className="body-4 text-fg-muted">{t("ops.guard.title")}</dt>
            <dd data-testid="guard-global" className="body-4 text-fg">
              {t(global.level === "off" ? "guard.global.off" : "guard.global.integrity_off")}
            </dd>
            <dd className="body-5 text-fg-muted">{sinceText(global, now)}</dd>
          </div>
        ) : null}
      </dl>
      {heldByOperator ? (
        <p data-testid="guard-held" className="body-5 text-fg-muted">
          {t("guard.held")}
        </p>
      ) : (
        <form action={action} data-testid="guard-form" className={FORM}>
          <input type="hidden" name="appId" value={appId} />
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
                    checked={chosen === option}
                    onChange={() => setChosen(option)}
                    className="size-4 accent-primary"
                  />
                  {t(`switches.level.${option}`)}
                </label>
              ))}
            </div>
            {errorOf(state, "level") ? (
              <p role="alert" className="body-5 text-sev-critical-text">
                {errorOf(state, "level")}
              </p>
            ) : null}
          </fieldset>
          {errorOf(state, "") ? (
            <p role="alert" className="body-5 text-sev-critical-text">
              {errorOf(state, "")}
            </p>
          ) : null}
          {chosen === "off" ? (
            <div data-testid="guard-typed" className="max-w-xl">
              <Input
                id="guard-typed-app"
                name="typedApp"
                label={t("guard.typed", { appId })}
                help={t("guard.typed.help")}
                error={errorOf(state, "typedApp")}
                data-ask-again=""
                required
                aria-required="true"
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
              />
            </div>
          ) : null}
          <div className="max-w-xl">
            <Input
              id="guard-reason"
              name="reason"
              label={t("safeMode.reason")}
              help={t("guard.reason.help")}
              error={errorOf(state, "reason")}
              required
              aria-required="true"
              maxLength={AUDIT_LIMITS.reasonMax}
              autoComplete="off"
              defaultValue={state?.reason ?? ""}
            />
          </div>
          <div>
            <SubmitButton pendingLabel={t("safeMode.sending")}>{t("guard.submit")}</SubmitButton>
          </div>
        </form>
      )}
    </div>
  );
}
