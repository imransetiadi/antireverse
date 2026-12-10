"use client";

import { useActionState, useEffect, useRef, useState } from "react";
import { type SignInState, signInAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { Input } from "@/components/input.tsx";
import { t } from "@/lib/t.ts";

const EMAIL_ID = "signin-email";
const CODE_ID = "signin-code";

/**
 * Signs in by email (slice 24a): the address, then the code of six digits mailed to it. The code is never refilled; the
 * address is the person's own and is kept for the second step.
 */
export function SignInForm() {
  const [state, formAction, pending] = useActionState<SignInState, FormData>(signInAction, null);
  // "Use another address" returns to the first step without a request.
  const [restarted, setRestarted] = useState<SignInState>(null);
  const field = useRef<HTMLInputElement>(null);
  const atCode = state?.step === "code" && restarted !== state;

  // After each answer, focus goes to the one field of the step; its error is linked to it.
  useEffect(() => {
    if (state !== null) field.current?.focus();
  }, [state]);

  if (atCode) {
    return (
      <form action={formAction} noValidate className="flex flex-col gap-4" data-testid="signin-code-step">
        <p data-testid="signin-code-sent" className="break-words">
          {t("signin.code.sent", { email: state.email })}
        </p>
        <input type="hidden" name="email" value={state.email} />
        <Input
          ref={field}
          id={CODE_ID}
          name="code"
          label={t("signin.code")}
          error={state.message}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          spellCheck={false}
          aria-required="true"
          mono
        />
        <div className="flex flex-wrap gap-3">
          <Button type="submit" disabled={pending}>
            {pending ? t("signin.code.submitting") : t("signin.code.submit")}
          </Button>
          <Button type="button" variant="secondary" onClick={() => setRestarted(state)}>
            {t("signin.code.again")}
          </Button>
        </div>
      </form>
    );
  }

  const email = state?.email ?? "";
  const message = state?.step === "email" ? state.message : undefined;
  return (
    <form action={formAction} noValidate className="flex flex-col gap-4" data-testid="signin-email-step">
      <Input
        ref={field}
        id={EMAIL_ID}
        name="email"
        type="email"
        label={t("signin.email")}
        defaultValue={email}
        error={message}
        autoComplete="email"
        spellCheck={false}
        aria-required="true"
      />
      <div>
        <Button type="submit" disabled={pending}>
          {pending ? t("signin.email.submitting") : t("signin.email.submit")}
        </Button>
      </div>
    </form>
  );
}
