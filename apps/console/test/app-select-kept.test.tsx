import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Slice 26i: after a refusal a form keeps what was chosen in "Applies to". It used to fall back to "The whole
// Organization", so correcting a typo and submitting again made an Organization-wide row, or key, in place of one App's.
// The real components with the real server actions; only the API client is a stand-in.

const session = vi.hoisted(() => ({ key: "" }));
vi.mock("@/lib/session.ts", () => ({ readSession: vi.fn(async () => session.key), readSessionToken: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
  useRouter: () => ({ refresh: vi.fn() }),
}));
vi.mock("next/headers", () => ({ headers: async () => new Headers(), cookies: vi.fn() }));
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  createAllowlistEntry: vi.fn(),
  createAlertChannel: vi.fn(),
  createTarget: vi.fn(),
  createAdminKey: vi.fn(),
}));

import { AddChannelForm } from "@/features/alerts/add-channel-form.tsx";
import { AddRangeForm } from "@/features/allowlist/add-range-form.tsx";
import { MakeKeyForm } from "@/features/keys/make-key-form.tsx";
import { AddTargetForm } from "@/features/prove/add-target-form.tsx";
import * as api from "@/lib/api.ts";

const A = "app_aaaaaaaaaaaaaaaaaaaaaaaa";
const B = "app_bbbbbbbbbbbbbbbbbbbbbbbb";
const APPS = [
  { id: A, name: "Alpha" },
  { id: B, name: "Beta" },
];

const field = (container: HTMLElement, name: string) => {
  const found = container.querySelector<HTMLInputElement | HTMLSelectElement>(`[name="${name}"]`);
  if (found === null) throw new Error(`No field ${name}.`);
  return found;
};
const fill = (container: HTMLElement, values: Record<string, string>) => {
  for (const [name, value] of Object.entries(values)) fireEvent.change(field(container, name), { target: { value } });
};
const submit = (container: HTMLElement) => {
  const button = container.querySelector<HTMLButtonElement>("button[type=submit]");
  if (button === null) throw new Error("No submit button.");
  fireEvent.click(button);
};

beforeEach(() => {
  session.key = `ars_${"a".repeat(43)}:org_0123456789abcdef01234567`;
  // A refusal the page can show: what the test looks at is the request that was sent.
  for (const create of [api.createAllowlistEntry, api.createAlertChannel, api.createTarget, api.createAdminKey])
    vi.mocked(create as (...args: unknown[]) => Promise<never>)
      .mockReset()
      .mockRejectedValue(new api.ApiError("unreachable", 0));
});

describe("Applies to, after a refusal", () => {
  it.each([false, true])("keeps the App of a never-block range (scoped to a Member's Apps: %s)", async (scoped) => {
    const { container } = render(<AddRangeForm apps={APPS} scoped={scoped} />);
    fill(container, { cidr: "192.0.2.77/24", note: "office", app: B });
    submit(container);
    await screen.findByTestId("error-summary");
    expect(field(container, "app").value).toBe(B);
    fill(container, { cidr: "192.0.2.0/24" });
    submit(container);
    await waitFor(() => expect(api.createAllowlistEntry).toHaveBeenCalled());
    expect(vi.mocked(api.createAllowlistEntry).mock.calls[0]?.[1]).toEqual({
      cidr: "192.0.2.0/24",
      note: "office",
      app_id: B,
    });
  });

  it("keeps the App of a target", async () => {
    const { container } = render(<AddTargetForm apps={APPS} />);
    fill(container, { host: "https://beta.acme-shop.io/", app: B });
    submit(container);
    await screen.findByTestId("error-summary");
    expect(field(container, "app").value).toBe(B);
    fill(container, { host: "beta.acme-shop.io" });
    submit(container);
    await waitFor(() => expect(api.createTarget).toHaveBeenCalled());
    expect(vi.mocked(api.createTarget).mock.calls[0]?.[1]).toEqual({ host: "beta.acme-shop.io", app_id: B });
  });

  it.each([
    ["webhook", { url: "ftp://hooks.example.com/b" }, { url: "https://hooks.example.com/b" }],
    ["email", { recipients: "nobody" }, { recipients: "team@example.com" }],
  ])("keeps the App of a %s channel", async (kind, wrong, right) => {
    const { container } = render(<AddChannelForm smtpConfigured apps={APPS} />);
    fill(container, { kind });
    fill(container, { name: "team b", app: B, ...wrong });
    submit(container);
    await screen.findByTestId("error-summary");
    expect(field(container, "app").value).toBe(B);
    fill(container, right);
    submit(container);
    await waitFor(() => expect(api.createAlertChannel).toHaveBeenCalled());
    expect(vi.mocked(api.createAlertChannel).mock.calls[0]?.[1]).toMatchObject({ kind, name: "team b", app_id: B });
  });

  // The URL is never sent back, so two refusals of one can be equal in everything the action returns.
  it("keeps the kind and the App of a Slack channel over two equal refusals", async () => {
    const { container } = render(<AddChannelForm smtpConfigured apps={APPS} />);
    fill(container, { kind: "slack" });
    fill(container, { name: "team b", app: B, url: "ftp://hooks.example.com/b" });
    submit(container);
    const first = await screen.findByTestId("error-summary");
    fill(container, { url: "ftp://hooks.example.com/c" });
    submit(container);
    await waitFor(() => expect(screen.getByTestId("error-summary")).not.toBe(first));
    expect(field(container, "kind").value).toBe("slack");
    fill(container, { url: "https://hooks.example.com/b" });
    submit(container);
    await waitFor(() => expect(api.createAlertChannel).toHaveBeenCalled());
    expect(vi.mocked(api.createAlertChannel).mock.calls[0]?.[1]).toMatchObject({ kind: "slack", app_id: B });
  });

  it("gives the focus to the refusal of an admin key", async () => {
    const { container } = render(<MakeKeyForm apps={APPS} />);
    for (let round = 0; round < 2; round += 1) {
      fill(container, { name: "   " });
      container.querySelector<HTMLButtonElement>("button[type=submit]")?.focus();
      submit(container);
      await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId("make-key-error")));
    }
  });

  it("keeps the App and the expiry of an admin key", async () => {
    const { container } = render(<MakeKeyForm apps={APPS} />);
    fill(container, { name: "   ", app: B, expiry: "30" });
    submit(container);
    await screen.findByTestId("make-key-error");
    expect(field(container, "app").value).toBe(B);
    expect(field(container, "expiry").value).toBe("30");
    fill(container, { name: "ci for b" });
    submit(container);
    await waitFor(() => expect(api.createAdminKey).toHaveBeenCalled());
    expect(vi.mocked(api.createAdminKey).mock.calls[0]?.[1]).toEqual({
      name: "ci for b",
      app_id: B,
      expires_in_days: 30,
    });
  });

  it("starts at the whole Organization, and a refusal of that choice keeps it", async () => {
    const { container } = render(<AddRangeForm apps={APPS} />);
    expect(field(container, "app").value).toBe("");
    fill(container, { cidr: "nonsense" });
    submit(container);
    await screen.findByTestId("error-summary");
    expect(field(container, "app").value).toBe("");
  });
});
