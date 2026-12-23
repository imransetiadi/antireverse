"use client";

import { useActionState, useEffect, useRef } from "react";
import { type MakeKeyState, makeKeyAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { Input } from "@/components/input.tsx";
import { KeyReveal } from "@/components/key-reveal.tsx";
import { roundOf } from "@/lib/action-round.ts";
import { t } from "@/lib/t.ts";

const DAYS = [30, 90, 365] as const;

/**
 * An Owner makes an admin key (slice 24c2). On success the form gives way to the key, which exists only in this
 * component's action state: gone after a reload or a navigation, never in a URL, and not in the list below it.
 */
export function MakeKeyForm({ apps = [] }: { apps?: { id: string; name: string }[] }) {
  const [state, formAction, pending] = useActionState<MakeKeyState, FormData>(makeKeyAction, null);
  const values = state?.ok === false ? state.values : undefined;
  const refusal = useRef<HTMLParagraphElement>(null);
  // The answer mounts the form anew, so the button that had the focus is gone: the refusal takes it.
  useEffect(() => {
    if (state?.ok === false) refusal.current?.focus();
  }, [state]);

  return (
    <section aria-labelledby="make-key" className="flex flex-col gap-3">
      <h2 id="make-key" className="heading-6">
        {t("keys.make.title")}
      </h2>
      <p className="text-fg-muted">{t("keys.make.lead")}</p>
      {state?.ok ? (
        <div className="flex flex-col gap-4">
          <p data-testid="key-made" role="status" className="break-words">
            {t("keys.made", { name: state.name })}
          </p>
          <KeyReveal
            title={t("keys.made.title")}
            help={t("keys.made.help")}
            value={state.adminKey}
            testId="made-admin-key"
          />
        </div>
      ) : null}
      {/* A new key after a refusal: a select that stays mounted keeps its first default, and the App and the expiry
          chosen would fall back to the whole Organization and never. */}
      <form key={roundOf(state)} action={formAction} className="flex flex-col gap-4" data-testid="make-key-form">
        {state?.ok === false ? (
          <p ref={refusal} tabIndex={-1} data-testid="make-key-error" role="alert" className="text-sev-critical-text">
            {state.message}
          </p>
        ) : null}
        <Input
          id="key-name"
          name="name"
          label={t("keys.make.name")}
          hint={t("keys.make.name.help")}
          defaultValue={values?.name ?? ""}
          autoComplete="off"
          spellCheck={false}
          maxLength={64}
          required
        />
        <div className="flex flex-col gap-1">
          <label htmlFor="key-app" className="title-4 text-fg">
            {t("keys.make.app")}
          </label>
          <select
            id="key-app"
            name="app"
            defaultValue={values?.app ?? ""}
            aria-describedby="key-app-help"
            className="rounded-control border border-border-strong bg-bg px-3 py-2 text-fg"
          >
            <option value="">{t("keys.make.app.org")}</option>
            {apps.map((app) => (
              <option key={app.id} value={app.id}>
                {app.name}
              </option>
            ))}
          </select>
          <p id="key-app-help" className="body-5 text-fg-muted">
            {t("keys.make.app.help")}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="key-expiry" className="title-4 text-fg">
            {t("keys.make.expiry")}
          </label>
          <select
            id="key-expiry"
            name="expiry"
            defaultValue={values?.days ?? ""}
            className="rounded-control border border-border-strong bg-bg px-3 py-2 text-fg"
          >
            <option value="">{t("keys.make.expiry.never")}</option>
            {DAYS.map((days) => (
              <option key={days} value={String(days)}>
                {t("keys.make.expiry.days", { days: String(days) })}
              </option>
            ))}
          </select>
        </div>
        <div>
          <Button type="submit" disabled={pending}>
            {pending ? t("keys.make.submitting") : t("keys.make.submit")}
          </Button>
        </div>
      </form>
    </section>
  );
}
