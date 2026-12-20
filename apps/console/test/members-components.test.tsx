import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/app/actions.ts", () => ({
  signOutAction: vi.fn(),
  signInAction: vi.fn(),
  claimOrganizationAction: vi.fn(),
  changeMemberRoleAction: vi.fn(),
  removeMemberAction: vi.fn(),
  resetMemberPasskeysAction: vi.fn(),
  setMemberAppAction: vi.fn(),
  revokeInvitationAction: vi.fn(),
  inviteMemberAction: vi.fn(),
}));

import { InvitationList } from "@/features/members/invitation-list.tsx";
import { InviteForm } from "@/features/members/invite-form.tsx";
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

describe("MemberList per-App access (slice 26b)", () => {
  const scoped = [
    {
      user_id: "usr_fedcba9876543210fedcba98",
      email: "cy@example.com",
      role: "member" as const,
      created_at: "2026-12-10T08:00:00.000Z",
    },
  ];
  const apps = [
    { id: "app_0123456789abcdef01234567", name: "Shop" },
    { id: "app_abcdef0123456789abcdef01", name: "Blog" },
  ];

  it("gives a Member one role select per App, set from their grants, for an Owner", () => {
    render(
      <MemberList
        organization="Acme"
        members={scoped}
        canManage
        apps={apps}
        grants={{
          usr_fedcba9876543210fedcba98: [
            { app_id: "app_0123456789abcdef01234567", role: "viewer", created_at: "2026-12-10T08:00:00.000Z" },
          ],
        }}
      />,
    );
    const panel = screen.getByTestId("member-apps");
    expect(panel.textContent).toContain("Apps (1)");
    const shop = screen.getByRole("combobox", { name: "Role of cy@example.com on Shop" }) as HTMLSelectElement;
    expect(shop.value).toBe("viewer");
    expect([...shop.options].map((option) => option.value)).toEqual(["none", "viewer", "admin"]);
    const blog = screen.getByRole("combobox", { name: "Role of cy@example.com on Blog" }) as HTMLSelectElement;
    expect(blog.value).toBe("none");
  });

  it("says a Member without grants sees nothing, and offers no panel for other roles or non-Owners", () => {
    const { unmount } = render(<MemberList organization="Acme" members={scoped} canManage apps={apps} />);
    expect(screen.getByText(/sees nothing until you give them an App/)).toBeTruthy();
    unmount();
    const other = render(<MemberList organization="Acme" members={members} canManage apps={apps} />);
    expect(screen.queryByTestId("member-apps")).toBeNull();
    other.unmount();
    render(<MemberList organization="Acme" members={scoped} canManage={false} apps={apps} />);
    expect(screen.queryByTestId("member-apps")).toBeNull();
  });
});

describe("MemberList", () => {
  it("lists each member's address, role and the time they joined, in a captioned table", () => {
    render(<MemberList organization="Acme" members={members} canManage={false} />);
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

  it("shows role and removal controls to an Owner only", () => {
    const { unmount } = render(<MemberList organization="Acme" members={members} canManage={false} />);
    expect(screen.queryByRole("button", { name: /Remove/ })).toBeNull();
    expect(screen.queryByRole("combobox")).toBeNull();
    unmount();
    render(<MemberList organization="Acme" members={members} canManage />);
    expect(screen.getByRole("button", { name: "Remove ana@example.com from this Organization" })).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Reset the passkeys of ana@example.com and end their sessions" }),
    ).toBeTruthy();
    const select = screen.getByRole("combobox", { name: "Change role of bo@example.com" }) as HTMLSelectElement;
    expect([...select.options].map((option) => option.value)).toEqual(["owner", "admin", "viewer", "member"]);
    expect(select.value).toBe("owner");
  });

  it("says so when no one has signed in yet", () => {
    render(<MemberList organization="Acme" members={[]} canManage={false} />);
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

describe("InvitationList and InviteForm", () => {
  const invitations = [
    {
      id: "inv_0123456789abcdef01234567",
      email: "guest@example.com",
      role: "viewer" as const,
      grants: [],
      invited_by: "usr_0123456789abcdef01234567",
      created_at: "2026-12-18T08:00:00.000Z",
      expires_at: "2026-12-25T08:00:00.000Z",
    },
  ];

  it("lists pending invitations, with Revoke for an Owner only", () => {
    const { unmount } = render(<InvitationList organization="Acme" invitations={invitations} canManage={false} />);
    expect(screen.getAllByTestId("invitation-row")).toHaveLength(1);
    expect(screen.getByText("guest@example.com")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull();
    unmount();
    render(<InvitationList organization="Acme" invitations={invitations} canManage />);
    expect(screen.getByRole("button", { name: "Revoke the invitation to guest@example.com" })).toBeTruthy();
  });

  it("says so when nothing is pending", () => {
    render(<InvitationList organization="Acme" invitations={[]} canManage />);
    expect(screen.getByTestId("invitations-empty").textContent).toBe("No invitation is waiting.");
  });

  it("invites as Admin, Viewer or Member, never as Owner, and says nothing is mailed", () => {
    render(<InviteForm />);
    const role = screen.getByLabelText("Role") as HTMLSelectElement;
    expect([...role.options].map((option) => option.value)).toEqual(["admin", "viewer", "member"]);
    expect(role.value).toBe("viewer");
    expect(screen.getByLabelText("Email address").getAttribute("type")).toBe("email");
    expect(screen.getByText(/Nothing is mailed/)).toBeTruthy();
    expect(screen.queryByTestId("invite-apps")).toBeNull();
  });

  it("offers one role select per App for a Member's grants when the Organization has Apps (slice 26d)", () => {
    render(<InviteForm apps={[{ id: "app_0123456789abcdef01234567", name: "Shop" }]} />);
    const shop = screen.getByLabelText("Shop") as HTMLSelectElement;
    expect(shop.name).toBe("grant_app_0123456789abcdef01234567");
    expect([...shop.options].map((option) => option.value)).toEqual(["none", "viewer", "admin"]);
    expect(shop.value).toBe("none");
  });
});
