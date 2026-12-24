import { EXAMPLE_RULES_OF_ENGAGEMENT, EXAMPLE_TARGET } from "@antireverse/protocol";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// Slice 15b (the owner's O-2): the Rules of Engagement form offers the signed "query strings" field, and a version
// says whether it allows them.
vi.mock("@/app/actions.ts", () => ({
  signRulesOfEngagementAction: vi.fn(),
  signOutAction: vi.fn(),
}));

import { RoeForm } from "@/features/prove/roe-form.tsx";
import { RoeVersionCard } from "@/features/prove/roe-version.tsx";

describe("query strings in the Rules of Engagement", () => {
  it("the form has an unticked box with a label and a help text that says what it authorises", () => {
    render(<RoeForm targets={[EXAMPLE_TARGET]} />);
    const box = screen.getByRole("checkbox", { name: "Allow query strings" }) as HTMLInputElement;
    expect(box.name).toBe("queries");
    expect(box.checked).toBe(false);
    expect(screen.getByTestId("roe-queries-help").textContent).toBe(
      "A Campaign may then add query strings to its GET and HEAD requests: fixed test values, the parameters you list or the target shows, and short text an AI model chooses. Left unticked, such a Campaign sends none and does not test how the target treats query values.",
    );
    expect(box.getAttribute("aria-describedby")).toBe("roe-queries-help");
  });

  it("a version says whether query strings are allowed; one signed without the field does not allow them", () => {
    const { unmount } = render(<RoeVersionCard version={EXAMPLE_RULES_OF_ENGAGEMENT} targets={[EXAMPLE_TARGET]} />);
    expect(screen.getByTestId("roe-queries").textContent).toBe("Not allowed");
    unmount();
    render(
      <RoeVersionCard version={{ ...EXAMPLE_RULES_OF_ENGAGEMENT, queries: "allowed" }} targets={[EXAMPLE_TARGET]} />,
    );
    expect(screen.getByTestId("roe-queries").textContent).toBe("Allowed");
  });
});
