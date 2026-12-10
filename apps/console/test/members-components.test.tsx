import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/app/actions.ts", () => ({
  signOutAction: vi.fn(),
  signInAction: vi.fn(),
  claimOrganizationAction: vi.fn(),
}));

import { MemberList } from "@/features/members/member-list.tsx";
import { ClaimOrganizationForm } from "@/features/onboarding/claim-organization-form.tsx";
import { SignInForm } from "@/features/onboarding/sign-in-form.tsx";

// Slice 24a: Settings → Members (read only), the sign-in form's first step and the claim form.

const members = [
  {
    user_id: "usr_0123456789abcdef01234567",
    email: "ana@example.com",
    role: "owner" as const,
    created_at: "2026-12-10T08:00:00.000Z",
  },
  {
    user_id: "usr_abcdef0123456789abcdef01",
    email: "bo@example.com",
    role: "owner" as const,
    created_at: "2026-12-10T09:30:00.000Z",
  },
];

describe("MemberList", () => {
  it("lists each member's address, role and the time they joined, in a captioned table", () => {
    render(<MemberList organization="Acme" members={members} />);
    const table = screen.getByRole("table", { name: "Members of Acme" });
    const rows = within(table).getAllByTestId("member-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]?.textContent).toContain("ana@example.com");
    expect(rows[0]?.textContent).toContain("Owner");
    expect(rows[0]?.textContent).toContain("2026-12-10 08:00:00");
    expect(
      within(table)
        .getAllByRole("columnheader")
        .map((cell) => cell.textContent),
    ).toEqual(["Email", "Role", "Joined"]);
  });

  it("says so when no one has signed in yet", () => {
    render(<MemberList organization="Acme" members={[]} />);
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByTestId("members-empty").textContent).toBe(
      "No one has signed in to this Organization yet. Its admin key still works for machines.",
    );
  });
});

describe("SignInForm", () => {
  it("asks for an email address first, and never for an admin key", () => {
    render(<SignInForm />);
    expect(screen.getByLabelText("Email address").getAttribute("type")).toBe("email");
    expect(screen.getByRole("button", { name: "Send code" })).toBeTruthy();
    expect(screen.queryByLabelText("Admin key")).toBeNull();
  });
});

describe("ClaimOrganizationForm", () => {
  it("takes the admin key in a password field that is never filled in", () => {
    render(<ClaimOrganizationForm />);
    const field = screen.getByLabelText("Admin key") as HTMLInputElement;
    expect(field.type).toBe("password");
    expect(field.value).toBe("");
    expect(screen.getByRole("button", { name: "Claim organization" })).toBeTruthy();
  });
});
