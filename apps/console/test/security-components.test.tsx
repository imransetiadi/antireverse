import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn(), replace: vi.fn() }) }));
vi.mock("@/app/actions.ts", () => ({
  signOutAction: vi.fn(),
  removePasskeyAction: vi.fn(),
  startPasskeyRegistrationAction: vi.fn(),
  finishPasskeyRegistrationAction: vi.fn(),
  startStepUpAction: vi.fn(),
  finishStepUpAction: vi.fn(),
  startStepUpCodeAction: vi.fn(),
  finishStepUpCodeAction: vi.fn(),
}));

import { AddPasskey } from "@/features/security/add-passkey.tsx";
import { PasskeyList } from "@/features/security/passkey-list.tsx";
import { StepUpPanel } from "@/features/security/step-up-panel.tsx";
import { fromBase64Url, toBase64Url } from "@/features/security/webauthn-client.ts";

// Slice 24b: Settings → Security and the step-up page.

describe("PasskeyList", () => {
  const passkeys = [
    {
      id: "pk_000000000000000000000001",
      name: "Work laptop",
      created_at: "2026-12-10T08:00:00.000Z",
      last_used_at: null,
    },
    {
      id: "pk_000000000000000000000002",
      name: "Phone",
      created_at: "2026-12-11T08:00:00.000Z",
      last_used_at: "2026-12-12T09:30:00.000Z",
    },
  ];

  it("shows each passkey's name and times in a captioned table, with a remove button each", () => {
    render(<PasskeyList passkeys={passkeys} />);
    const table = screen.getByRole("table", { name: "Table of your passkeys" });
    const rows = within(table).getAllByTestId("passkey-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]?.textContent).toContain("Work laptop");
    expect(rows[0]?.textContent).toContain("Never");
    expect(rows[1]?.textContent).toContain("2026-12-12 09:30:00");
    expect(screen.getByRole("button", { name: "Remove the passkey Phone" })).toBeTruthy();
  });

  it("says so when there is none", () => {
    render(<PasskeyList passkeys={[]} />);
    expect(screen.getByTestId("passkeys-empty")).toBeTruthy();
  });
});

describe("AddPasskey", () => {
  it("asks for a name and has one button", () => {
    render(<AddPasskey />);
    expect(screen.getByLabelText("Name")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Add passkey" })).toBeTruthy();
  });
});

describe("StepUpPanel", () => {
  it("offers a passkey only when the member has one, and an email code always", () => {
    const { unmount } = render(<StepUpPanel next="/settings/keys" hasPasskeys={false} />);
    expect(screen.queryByRole("button", { name: "Use my passkey" })).toBeNull();
    expect(screen.getByText(/You have no passkey/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Email me a code" })).toBeTruthy();
    unmount();
  });
});

describe("base64url", () => {
  it("round-trips bytes the way the API writes them", () => {
    const bytes = Uint8Array.from([0, 250, 251, 252, 253, 254, 255, 1, 2]);
    const text = toBase64Url(bytes.buffer);
    expect(text).toMatch(/^[A-Za-z0-9_-]+$/);
    expect([...new Uint8Array(fromBase64Url(text))]).toEqual([...bytes]);
  });
});
