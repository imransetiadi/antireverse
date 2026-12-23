"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";
import { finishPasskeyRegistrationAction, startPasskeyRegistrationAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { Input } from "@/components/input.tsx";
import { t } from "@/lib/t.ts";
import { fromBase64Url, supportsPasskeys, toBase64Url } from "./webauthn-client.ts";

/**
 * Adds a passkey (slice 24b): the server issues a challenge, the browser asks the person's device to make a credential,
 * and the server verifies what comes back. Only the public part is kept; nothing of this reaches a URL or storage.
 */
export function AddPasskey() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState<{ text: string; ok: boolean } | null>(null);

  async function add(event: FormEvent) {
    event.preventDefault();
    setMessage(null);
    if (name.trim().length === 0) return setMessage({ text: t("security.error.name.required"), ok: false });
    if (!supportsPasskeys()) return setMessage({ text: t("security.add.unsupported"), ok: false });
    setWorking(true);
    try {
      const started = await startPasskeyRegistrationAction();
      if (!started.ok) return setMessage({ text: started.message, ok: false });
      const { options } = started;
      let credential: Credential | null = null;
      try {
        credential = await navigator.credentials.create({
          publicKey: {
            challenge: fromBase64Url(options.challenge),
            rp: options.rp,
            user: {
              id: fromBase64Url(options.user.id),
              name: options.user.name,
              displayName: options.user.display_name,
            },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            excludeCredentials: options.exclude_credentials.map((id) => ({
              type: "public-key" as const,
              id: fromBase64Url(id),
            })),
            authenticatorSelection: { residentKey: "required", userVerification: "required" },
            attestation: "none",
            timeout: 60_000,
          },
        });
      } catch {
        return setMessage({ text: t("security.add.cancelled"), ok: false });
      }
      if (!(credential instanceof PublicKeyCredential))
        return setMessage({ text: t("security.add.cancelled"), ok: false });
      const response = credential.response as AuthenticatorAttestationResponse;
      const done = await finishPasskeyRegistrationAction({
        name,
        id: toBase64Url(credential.rawId),
        clientDataJSON: toBase64Url(response.clientDataJSON),
        attestationObject: toBase64Url(response.attestationObject),
      });
      if (!done.ok) return setMessage({ text: done.message, ok: false });
      setName("");
      setMessage({ text: t("security.add.done"), ok: true });
      router.refresh();
    } finally {
      setWorking(false);
    }
  }

  return (
    <section aria-labelledby="add-passkey" className="flex flex-col gap-3">
      <h2 id="add-passkey" className="heading-6">
        {t("security.add.title")}
      </h2>
      <div className="flex flex-col gap-4" data-testid="add-passkey">
        {message === null ? null : (
          <p
            data-testid="add-passkey-message"
            role={message.ok ? "status" : "alert"}
            className={message.ok ? "" : "text-sev-critical-text"}
          >
            {message.text}
          </p>
        )}
        {/* A form, so that the name is still there after "Confirm it is you" (slice 46). */}
        <form onSubmit={add} className="flex flex-col gap-4">
          <Input
            id="passkey-name"
            name="name"
            label={t("security.add.name")}
            hint={t("security.add.name.help")}
            value={name}
            onChange={(event) => setName(event.target.value)}
            autoComplete="off"
            spellCheck={false}
            maxLength={64}
          />
          <div>
            <Button type="submit" disabled={working}>
              {working ? t("security.add.working") : t("security.add.submit")}
            </Button>
          </div>
        </form>
      </div>
    </section>
  );
}
