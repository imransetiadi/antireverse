"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { finishStepUpAction, finishStepUpCodeAction, startStepUpAction, startStepUpCodeAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { Input } from "@/components/input.tsx";
import { t } from "@/lib/t.ts";
import { confirmedChange } from "./kept-change.tsx";
import { fromBase64Url, supportsPasskeys, toBase64Url } from "./webauthn-client.ts";

/**
 * Confirms it is the person (slice 24b), by a passkey or by a fresh email code, and goes back to `next`. The server
 * decides what counts: this only carries the challenge and the answer.
 */
export function StepUpPanel({ next, hasPasskeys }: { next: string; hasPasskeys: boolean }) {
  const router = useRouter();
  const [message, setMessage] = useState<string | null>(null);
  const [sent, setSent] = useState(false);
  const [code, setCode] = useState("");
  const [working, setWorking] = useState(false);

  const back = (to: string | undefined) => router.replace(confirmedChange() ?? to ?? next);

  async function withPasskey() {
    setMessage(null);
    setWorking(true);
    try {
      const started = await startStepUpAction();
      if (!started.ok) return setMessage(started.message);
      const { options } = started;
      let credential: Credential | null = null;
      try {
        credential = await navigator.credentials.get({
          publicKey: {
            challenge: fromBase64Url(options.challenge),
            rpId: options.rp_id,
            allowCredentials: options.allow_credentials.map((id) => ({
              type: "public-key" as const,
              id: fromBase64Url(id),
            })),
            userVerification: "preferred",
            timeout: 60_000,
          },
        });
      } catch {
        return setMessage(t("stepup.passkey.cancelled"));
      }
      if (!(credential instanceof PublicKeyCredential)) return setMessage(t("stepup.passkey.cancelled"));
      const response = credential.response as AuthenticatorAssertionResponse;
      const done = await finishStepUpAction({
        id: toBase64Url(credential.rawId),
        clientDataJSON: toBase64Url(response.clientDataJSON),
        authenticatorData: toBase64Url(response.authenticatorData),
        signature: toBase64Url(response.signature),
        next,
      });
      if (!done.ok) return setMessage(done.message);
      back(done.next);
    } finally {
      setWorking(false);
    }
  }

  async function sendCode() {
    setMessage(null);
    setWorking(true);
    try {
      const done = await startStepUpCodeAction();
      if (!done.ok) return setMessage(done.message);
      setSent(true);
    } finally {
      setWorking(false);
    }
  }

  async function confirmCode() {
    setMessage(null);
    setWorking(true);
    try {
      const done = await finishStepUpCodeAction({ code, next });
      if (!done.ok) return setMessage(done.message);
      back(done.next);
    } finally {
      setWorking(false);
    }
  }

  return (
    <div className="flex flex-col gap-6" data-testid="step-up">
      {message === null ? null : (
        <p data-testid="step-up-message" role="alert" className="text-sev-critical-text">
          {message}
        </p>
      )}
      <section aria-labelledby="stepup-passkey" className="flex flex-col gap-3">
        <h2 id="stepup-passkey" className="heading-6">
          {t("stepup.passkey.title")}
        </h2>
        {hasPasskeys && supportsPasskeys() ? (
          <div>
            <Button type="button" onClick={withPasskey} disabled={working}>
              {working ? t("stepup.passkey.working") : t("stepup.passkey.submit")}
            </Button>
          </div>
        ) : (
          <p className="text-fg-muted">{t("stepup.passkey.none")}</p>
        )}
      </section>
      <section aria-labelledby="stepup-code" className="flex flex-col gap-3">
        <h2 id="stepup-code" className="heading-6">
          {t("stepup.code.title")}
        </h2>
        {sent ? (
          <>
            <p role="status">{t("stepup.code.sent")}</p>
            <Input
              id="stepup-code-input"
              name="code"
              label={t("stepup.code.label")}
              value={code}
              onChange={(event) => setCode(event.target.value)}
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
            />
            <div>
              <Button type="button" onClick={confirmCode} disabled={working}>
                {t("stepup.code.submit")}
              </Button>
            </div>
          </>
        ) : (
          <div>
            <Button type="button" variant="secondary" onClick={sendCode} disabled={working}>
              {t("stepup.code.send")}
            </Button>
          </div>
        )}
      </section>
    </div>
  );
}
