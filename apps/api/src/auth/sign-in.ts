import { AUTH_LIMITS } from "@antireverse/protocol";
import type { Logger } from "../log.ts";
import { buildMessage, type MailText, newMessageId } from "../mail/message.ts";
import type { EmailDeps } from "../notify/notifier.ts";

// Slice 24a: where sign-in codes go. In production, the service's SMTP account (slice 06b's mailer). In development,
// `AR_AUTH_DEV_CODES=1` prints them on the API's standard error instead (refused when NODE_ENV is production). Without
// either, sign-in is unavailable (503) and admin keys still work.

/** Delivers a sign-in code. Called after the code is recorded; never throws, and never logs the code or the address. */
export interface CodeSink {
  send(address: string, code: string): void;
}

/** The sign-in settings of the app. */
export interface SignInDeps {
  /** Where codes go. Without one, `POST /v1/auth/email/start` answers 503 `sign-in-unavailable`. */
  sink?: CodeSink | undefined;
  /** Codes mailed in a rolling day across every address (`AR_AUTH_CODES_PER_DAY`). Default `codesPerDayDefault`. */
  codesPerDay?: number | undefined;
  /** Codes mailed to one address in a rolling day (`AR_AUTH_CODES_PER_ADDRESS_PER_DAY`). Default `codesPerAddressPerDayDefault`. */
  codesPerAddressPerDay?: number | undefined;
  /** Codes asked for from one client network in a rolling day (`AR_AUTH_CODES_PER_CLIENT_PER_DAY`). Default `codesPerClientPerDayDefault`. */
  codesPerClientPerDay?: number | undefined;
}

/** The sign-in mail. It goes to an address that may belong to anyone, so it carries the code and nothing else. */
export function signInCodeMail(code: string): MailText {
  const minutes = AUTH_LIMITS.codeTtlSeconds / 60;
  return {
    subject: `[Airverse] Your sign-in code: ${code}`,
    body: [
      `Your Airverse sign-in code is ${code}.`,
      "",
      `It works once and expires in ${minutes} minutes.`,
      "If you did not try to sign in, ignore this mail: nobody can sign in without the code.",
      "",
    ].join("\n"),
  };
}

/** Mails codes through the service's SMTP account, one connection per code, after the response. */
export function smtpCodeSink(email: EmailDeps, logger: Logger, now: () => Date = () => new Date()): CodeSink {
  return {
    send(address, code) {
      const text = signInCodeMail(code);
      let data: string;
      try {
        data = buildMessage({
          from: email.sender,
          to: address,
          subject: text.subject,
          body: text.body,
          date: now(),
          messageId: newMessageId(email.sender.address),
        });
      } catch {
        logger.warn("sign-in code mail not built");
        return;
      }
      void email.mailer
        .send([{ from: email.sender.address, to: address, data }])
        .then(([result]) => {
          if (result === undefined || !result.ok) logger.warn("sign-in code mail not accepted by the SMTP server");
        })
        .catch(() => logger.warn("sign-in code mail failed"));
    },
  };
}

/** Development only: prints each code on standard error, where the developer running the API reads it. */
export function devCodeSink(write: (line: string) => void = (line) => process.stderr.write(`${line}\n`)): CodeSink {
  return {
    send(address, code) {
      write(`[development] Airverse sign-in code for ${address}: ${code}`);
    },
  };
}

/** The sign-in settings read at start-up. */
export interface SignInSettings {
  /** `AR_AUTH_DEV_CODES=1`: codes are printed on standard error instead of mailed. Never in production. */
  devCodes: boolean;
  /** `AR_AUTH_CODES_PER_DAY`: codes in a rolling day across every address. Default `codesPerDayDefault`. */
  codesPerDay: number | undefined;
  /** `AR_AUTH_CODES_PER_ADDRESS_PER_DAY`: codes to one address in a rolling day. Default `codesPerAddressPerDayDefault`. */
  codesPerAddressPerDay: number | undefined;
  /** `AR_AUTH_CODES_PER_CLIENT_PER_DAY`: codes from one client network in a rolling day. Default `codesPerClientPerDayDefault`. */
  codesPerClientPerDay: number | undefined;
}

export const SIGN_IN_VARIABLES = [
  "AR_AUTH_DEV_CODES",
  "AR_AUTH_CODES_PER_DAY",
  "AR_AUTH_CODES_PER_ADDRESS_PER_DAY",
  "AR_AUTH_CODES_PER_CLIENT_PER_DAY",
] as const;

/** A cap: unset or empty is undefined (the default applies); otherwise a whole number from 1, or the start stops. */
function readCap(
  env: Record<string, string | undefined>,
  name: (typeof SIGN_IN_VARIABLES)[number],
): number | undefined {
  const value = env[name];
  if (value === undefined || value === "") return undefined;
  if (!/^[1-9][0-9]{0,6}$/.test(value)) throw new Error(`${name} must be a whole number from 1.`);
  return Number(value);
}

/** Reads the sign-in settings. A value that is not understood stops the start; no message quotes a value. */
export function readSignInSettings(env: Record<string, string | undefined>): SignInSettings {
  const dev = env.AR_AUTH_DEV_CODES;
  let devCodes = false;
  if (dev === "1") devCodes = true;
  else if (dev !== undefined && dev !== "" && dev !== "0")
    throw new Error("AR_AUTH_DEV_CODES must be 1 (on) or 0 (off).");
  if (devCodes && env.NODE_ENV === "production") {
    throw new Error("AR_AUTH_DEV_CODES=1 prints sign-in codes and is refused in production (NODE_ENV=production).");
  }
  return {
    devCodes,
    codesPerDay: readCap(env, "AR_AUTH_CODES_PER_DAY"),
    codesPerAddressPerDay: readCap(env, "AR_AUTH_CODES_PER_ADDRESS_PER_DAY"),
    codesPerClientPerDay: readCap(env, "AR_AUTH_CODES_PER_CLIENT_PER_DAY"),
  };
}
