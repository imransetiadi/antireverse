"use client";

import { useActionState } from "react";
import { claimOrganizationAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { ErrorSummary, fieldError } from "@/components/error-summary.tsx";
import { Input } from "@/components/input.tsx";
import { t } from "@/lib/t.ts";

const KEY_ID = "claim-admin-key";

/**
 * Claims an Organization made before user accounts (slice 24a): its admin key, pasted once, makes the signed-in person
 * its Owner. The field is never refilled: a refused key is pasted again.
 */
export function ClaimOrganizationForm() {
  const [state, formAction, pending] = useActionState(claimOrganizationAction, null);
  const errors = state?.errors ?? [];
  return (
    <form action={formAction} noValidate className="flex flex-col gap-4" data-testid="claim-form">
      <ErrorSummary errors={errors} fields={{ admin_key: { id: KEY_ID, label: t("claim.key") } }} />
      <Input
        id={KEY_ID}
        name="admin_key"
        type="password"
        label={t("claim.key")}
        error={fieldError(errors, "admin_key")}
        autoComplete="off"
        spellCheck={false}
        aria-required="true"
        mono
      />
      <div>
        <Button type="submit" variant="secondary" disabled={pending}>
          {pending ? t("claim.submitting") : t("claim.submit")}
        </Button>
      </div>
    </form>
  );
}
