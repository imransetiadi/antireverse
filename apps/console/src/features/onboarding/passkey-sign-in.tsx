"use client";

import { useState } from "react";
import { finishPasskeySignInAction, startPasskeySignInAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { fromBase64Url, supportsPasskeys, toBase64Url } from "@/features/security/webauthn-client.ts";
import { t } from "@/lib/t.ts";

/**
 * Signs in with a passkey (slice 24g): the browser offers the passkeys it holds for this site, the person proves
 * presence and verification on the device, and the server checks the assertion. No address is typed.
 */
export function PasskeySignIn() {
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function signIn() {
    setMessage(null);
    if (!supportsPasskeys()) return setMessage(t("signin.passkey.unsupported"));
    setWorking(true);
    try {
      const started = await startPasskeySignInAction();
      if (!started.ok) return setMessage(started.message);
      let credential: Credential | null = null;
      try {
        credential = await navigator.credentials.get({
          publicKey: {
            challenge: fromBase64Url(started.options.challenge),
            rpId: started.options.rp_id,
            userVerification: "required",
            timeout: 60_000,
          },
        });
      } catch {
        return setMessage(t("signin.passkey.failed"));
      }
      if (!(credential instanceof PublicKeyCredential)) return setMessage(t("signin.passkey.failed"));
      const response = credential.response as AuthenticatorAssertionResponse;
      if (response.userHandle === null) return setMessage(t("signin.passkey.failed"));
      // A success redirects; only a refusal returns.
      const done = await finishPasskeySignInAction({
        id: toBase64Url(credential.rawId),
        client_data_json: toBase64Url(response.clientDataJSON),
        authenticator_data: toBase64Url(response.authenticatorData),
        signature: toBase64Url(response.signature),
        user_handle: toBase64Url(response.userHandle),
      });
      setMessage(done.message);
    } finally {
      setWorking(false);
    }
  }

  return (
    <div className="flex flex-col gap-2" data-testid="signin-passkey">
      {message === null ? null : (
        <p role="alert" data-testid="signin-passkey-message" className="text-sev-critical-text">
          {message}
        </p>
      )}
      <div>
        <Button type="button" variant="secondary" disabled={working} onClick={signIn}>
          {working ? t("signin.passkey.working") : t("signin.passkey")}
        </Button>
      </div>
    </div>
  );
}
