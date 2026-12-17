import { describe, expect, it } from "vitest";
import { devCodeSink, readSignInSettings, SIGN_IN_VARIABLES, signInCodeMail } from "../src/auth/sign-in.ts";

// Slice 24a: the sign-in settings read at start-up. `AR_AUTH_DEV_CODES=1` prints codes on standard error, for
// development only: with NODE_ENV=production it stops the start. `AR_AUTH_CODES_PER_DAY` caps the codes of a day.

describe("sign-in settings (slice 24a)", () => {
  it("names its variables", () => {
    expect([...SIGN_IN_VARIABLES]).toEqual([
      "AR_AUTH_DEV_CODES",
      "AR_AUTH_CODES_PER_DAY",
      "AR_AUTH_CODES_PER_ADDRESS_PER_DAY",
      "AR_AUTH_CODES_PER_CLIENT_PER_DAY",
    ]);
  });

  it("is off and uncapped beyond the default when nothing is set", () => {
    const unset = {
      devCodes: false,
      codesPerDay: undefined,
      codesPerAddressPerDay: undefined,
      codesPerClientPerDay: undefined,
    };
    expect(readSignInSettings({})).toEqual(unset);
    expect(
      readSignInSettings({
        AR_AUTH_DEV_CODES: "",
        AR_AUTH_CODES_PER_DAY: "",
        AR_AUTH_CODES_PER_ADDRESS_PER_DAY: "",
        AR_AUTH_CODES_PER_CLIENT_PER_DAY: "",
      }),
    ).toEqual(unset);
  });

  it("turns development codes on with 1, and stops on anything else", () => {
    expect(readSignInSettings({ AR_AUTH_DEV_CODES: "1" }).devCodes).toBe(true);
    expect(readSignInSettings({ AR_AUTH_DEV_CODES: "0" }).devCodes).toBe(false);
    expect(() => readSignInSettings({ AR_AUTH_DEV_CODES: "yes" })).toThrow(/AR_AUTH_DEV_CODES must be 1/);
  });

  it("refuses development codes in production", () => {
    expect(() => readSignInSettings({ AR_AUTH_DEV_CODES: "1", NODE_ENV: "production" })).toThrow(/production/);
  });

  it("reads the daily cap as a positive whole number", () => {
    expect(readSignInSettings({ AR_AUTH_CODES_PER_DAY: "250" }).codesPerDay).toBe(250);
    for (const bad of ["0", "-1", "1.5", "lots", "1e3"]) {
      expect(() => readSignInSettings({ AR_AUTH_CODES_PER_DAY: bad })).toThrow(/AR_AUTH_CODES_PER_DAY/);
    }
  });

  it("reads the address's and the client network's daily caps as positive whole numbers", () => {
    const settings = readSignInSettings({
      AR_AUTH_CODES_PER_ADDRESS_PER_DAY: "12",
      AR_AUTH_CODES_PER_CLIENT_PER_DAY: "40",
    });
    expect(settings.codesPerAddressPerDay).toBe(12);
    expect(settings.codesPerClientPerDay).toBe(40);
    for (const name of ["AR_AUTH_CODES_PER_ADDRESS_PER_DAY", "AR_AUTH_CODES_PER_CLIENT_PER_DAY"]) {
      for (const bad of ["0", "-1", "1.5", "lots", "1e3"]) {
        expect(() => readSignInSettings({ [name]: bad })).toThrow(new RegExp(name));
      }
    }
  });

  it("mails the code and nothing about any Organization", () => {
    const mail = signInCodeMail("123456");
    expect(mail.subject).toContain("123456");
    expect(mail.body).toContain("123456");
    expect(mail.body).toContain("10 minutes");
    expect(mail.body).not.toMatch(/organization/i);
  });

  it("prints a development code where the developer reads it", () => {
    const lines: string[] = [];
    devCodeSink((line) => lines.push(line)).send("dev@example.com", "654321");
    expect(lines).toEqual(["[development] Airverse sign-in code for dev@example.com: 654321"]);
  });
});
