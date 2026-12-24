// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkSettings, publicApiUrl, trustedProxies } from "@/lib/settings.ts";
import { startOrExit } from "@/lib/start.ts";

// Slice 61: what the operator of a hosted Console sets: the API's address as customers reach it, for the set-up code,
// and the proxies whose word about a visitor's address is believed.

beforeEach(() => {
  vi.stubEnv("AR_API_URL", "http://api:8787");
  vi.stubEnv("AR_PUBLIC_API_URL", undefined);
  vi.stubEnv("AR_TRUSTED_PROXIES", undefined);
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("publicApiUrl", () => {
  it("is AR_PUBLIC_API_URL, without a slash at its end", () => {
    vi.stubEnv("AR_PUBLIC_API_URL", " https://api.example.org/ ");
    expect(publicApiUrl()).toBe("https://api.example.org");
    vi.stubEnv("AR_PUBLIC_API_URL", "https://example.org:8443/airverse/api//");
    expect(publicApiUrl()).toBe("https://example.org:8443/airverse/api");
    vi.stubEnv("AR_PUBLIC_API_URL", "http://10.0.0.7:8787");
    expect(publicApiUrl()).toBe("http://10.0.0.7:8787");
  });

  it("is the Console's own way to the API when it is not set, as before", () => {
    expect(publicApiUrl()).toBe("http://api:8787");
    vi.stubEnv("AR_PUBLIC_API_URL", "  ");
    expect(publicApiUrl()).toBe("http://api:8787");
    vi.stubEnv("AR_API_URL", undefined);
    expect(publicApiUrl()).toBe("http://127.0.0.1:8787");
  });

  it.each([
    "api.example.org",
    "//api.example.org",
    "ftp://api.example.org",
    "javascript:alert(1)",
    "https://user:secret@api.example.org",
    "https://user@api.example.org",
    "https://:secret@api.example.org",
    "https://api.example.org/?a=1",
    "https://api.example.org/#a",
    "https://",
    "https://api.example.org/it's",
    "https://api.example.org/`id`",
    "https://api.example.org/$(id)",
    "https://api.example.org/a!b",
    "https://https://api.example.org",
    "http:http://api.example.org",
    "https:api.example.org",
    "https:/api.example.org",
    "https://a.example.org,https://b.example.org",
    "https://*.example.org",
    "http://0.0.0.0:8787",
    "http://[::]:8787",
  ])("refuses %s, and names the setting without printing a password", (value) => {
    vi.stubEnv("AR_PUBLIC_API_URL", value);
    expect(() => publicApiUrl()).toThrow("AR_PUBLIC_API_URL");
    expect(() => publicApiUrl()).not.toThrow("secret");
  });
});

describe("AR_PUBLIC_API_URL beside AR_API_URL", () => {
  it("refuses the Console's own way to the API when only its network knows the name", () => {
    for (const value of ["http://api:8787", "http://api:8787/", "https://API"]) {
      vi.stubEnv("AR_PUBLIC_API_URL", value);
      expect(() => publicApiUrl(), value).toThrow("AR_PUBLIC_API_URL");
    }
  });

  it("allows a short name of a company's network, localhost and an address", () => {
    vi.stubEnv("AR_PUBLIC_API_URL", "http://airverse:8787");
    expect(publicApiUrl()).toBe("http://airverse:8787");
    for (const same of ["http://localhost:8787", "http://127.0.0.1:8787", "http://[fd00::7]:8787"]) {
      vi.stubEnv("AR_API_URL", same);
      vi.stubEnv("AR_PUBLIC_API_URL", same);
      expect(publicApiUrl()).toBe(same);
    }
  });
});

describe("trustedProxies", () => {
  it("reads AR_TRUSTED_PROXIES; nobody without it", () => {
    expect(trustedProxies()).toEqual([]);
    vi.stubEnv("AR_TRUSTED_PROXIES", "203.0.113.0/24");
    expect(trustedProxies().map(({ cidr }) => cidr)).toEqual(["203.0.113.0/24"]);
  });

  it("steps over none of the networks that `attached` stands for", () => {
    vi.stubEnv("AR_TRUSTED_PROXIES", "attached");
    expect(trustedProxies()).toEqual([]);
  });
});

describe("checkSettings", () => {
  it("passes on what can be read", () => {
    expect(() => checkSettings()).not.toThrow();
    vi.stubEnv("AR_PUBLIC_API_URL", "https://api.example.org");
    vi.stubEnv("AR_TRUSTED_PROXIES", "attached, 203.0.113.0/24");
    expect(() => checkSettings()).not.toThrow();
  });

  it("throws on either setting", () => {
    vi.stubEnv("AR_PUBLIC_API_URL", "api.example.org");
    expect(() => checkSettings()).toThrow("AR_PUBLIC_API_URL");
    vi.stubEnv("AR_PUBLIC_API_URL", "https://api.example.org");
    vi.stubEnv("AR_TRUSTED_PROXIES", "everyone");
    expect(() => checkSettings()).toThrow("AR_TRUSTED_PROXIES");
  });
});

describe("startOrExit", () => {
  it("ends the process with one line that names the setting", () => {
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      startOrExit();
      expect(exit).not.toHaveBeenCalled();
      vi.stubEnv("AR_PUBLIC_API_URL", "api.example.org");
      startOrExit();
      expect(exit).toHaveBeenCalledWith(1);
      expect(error).toHaveBeenCalledTimes(1);
      expect(error.mock.calls[0]?.[0]).toMatch(/^console failed to start: AR_PUBLIC_API_URL [^\n]*$/);
    } finally {
      exit.mockRestore();
      error.mockRestore();
    }
  });
});
