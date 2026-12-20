import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/app/actions.ts", () => ({
  signOutAction: vi.fn(),
  makeKeyAction: vi.fn(),
  revokeKeyAction: vi.fn(),
}));

import { KeyList } from "@/features/keys/key-list.tsx";
import { MakeKeyForm } from "@/features/keys/make-key-form.tsx";

// Slice 24c2: Settings → API keys. Each key as its fragments only; an Owner revokes active admin keys.

const AT = Date.parse("2026-12-18T09:00:00.000Z");
const base = {
  kind: "admin" as const,
  name: null,
  app_id: null,
  environment: null,
  created_at: "2026-12-10T08:00:00.000Z",
  created_by: null,
  expires_at: null,
  revoked_at: null,
};
const keys = [
  { ...base, id: "key_000000000000000000000001", name: "CI", prefix: "aro_AbCdEf", last4: "wxyz" },
  {
    ...base,
    id: "key_000000000000000000000002",
    name: "Old",
    prefix: "aro_GhIjKl",
    last4: "1234",
    expires_at: "2026-12-01T00:00:00.000Z",
  },
  {
    ...base,
    id: "key_000000000000000000000003",
    name: "Gone",
    prefix: "aro_MnOpQr",
    last4: "5678",
    revoked_at: "2026-12-11T00:00:00.000Z",
  },
  {
    ...base,
    id: "key_000000000000000000000004",
    kind: "shield" as const,
    prefix: "ark_prod_StUvWx",
    last4: "9abc",
    app_id: "app_0123456789abcdef01234567",
    environment: "production" as const,
  },
];

describe("KeyList", () => {
  it("shows each key's name, kind, fragments, expiry and status, in a captioned table", () => {
    render(<KeyList organization="Acme" keys={keys} canManage={false} at={AT} />);
    const table = screen.getByRole("table", { name: "API keys of Acme" });
    const rows = within(table).getAllByTestId("key-row");
    expect(rows.map((row) => row.getAttribute("data-status"))).toEqual(["active", "expired", "revoked", "active"]);
    expect(rows[0]?.textContent).toContain("aro_AbCdEf…wxyz");
    expect(rows[0]?.textContent).toContain("Never");
    expect(rows[3]?.textContent).toContain("(no name)");
    expect(rows[3]?.textContent).toContain("Shield, production");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("gives an Owner a revoke button on active admin keys only", () => {
    render(<KeyList organization="Acme" keys={keys} canManage at={AT} />);
    expect(screen.getAllByRole("button")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Revoke the admin key CI" })).toBeTruthy();
  });

  it("names the App of an admin key made for one (slice 26h1), and falls back to the id for an App it does not know", () => {
    const scoped = {
      ...base,
      id: "key_000000000000000000000005",
      name: "Alpha CI",
      prefix: "aro_ZzZzZz",
      last4: "0001",
    };
    render(
      <KeyList
        organization="Acme"
        keys={[
          { ...scoped, app_id: "app_0123456789abcdef01234567" },
          { ...scoped, id: "key_000000000000000000000006", app_id: "app_ffffffffffffffffffffffff" },
        ]}
        apps={[{ id: "app_0123456789abcdef01234567", name: "Alpha" }]}
        canManage={false}
        at={AT}
      />,
    );
    const rows = screen.getAllByTestId("key-row");
    expect(rows[0]?.textContent).toContain("Admin, App Alpha");
    expect(rows[1]?.textContent).toContain("Admin, App app_ffffffffffffffffffffffff");
  });

  it("says so when there is no key", () => {
    render(<KeyList organization="Acme" keys={[]} canManage={false} at={AT} />);
    expect(screen.getByTestId("keys-empty")).toBeTruthy();
  });
});

describe("MakeKeyForm", () => {
  it("asks for a name and an expiry, Never first", () => {
    render(<MakeKeyForm />);
    expect(screen.getByLabelText("Name")).toBeTruthy();
    const select = screen.getByLabelText("Expires") as HTMLSelectElement;
    expect([...select.options].map((option) => option.textContent)).toEqual([
      "Never",
      "In 30 days",
      "In 90 days",
      "In 365 days",
    ]);
    expect(screen.getByRole("button", { name: "Make key" })).toBeTruthy();
  });

  it("offers the Organization or one of its Apps, the Organization first (slice 26h1)", () => {
    render(
      <MakeKeyForm
        apps={[
          { id: "app_0123456789abcdef01234567", name: "Alpha" },
          { id: "app_89abcdef0123456789abcdef", name: "Beta" },
        ]}
      />,
    );
    const select = screen.getByLabelText("Reaches") as HTMLSelectElement;
    expect([...select.options].map((option) => option.textContent)).toEqual([
      "The whole Organization",
      "Alpha",
      "Beta",
    ]);
    expect(select.value).toBe("");
    expect([...select.options].map((option) => option.value)).toEqual([
      "",
      "app_0123456789abcdef01234567",
      "app_89abcdef0123456789abcdef",
    ]);
  });
});
