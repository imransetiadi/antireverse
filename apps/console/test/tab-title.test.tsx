// Slice 42: what is shown in place of a page names the tab, and gives the name back.
import { render } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import ErrorScreen from "@/app/error.tsx";
import NotFound from "@/app/not-found.tsx";
import { TabTitle } from "@/components/tab-title.tsx";

const ASKED_FOR = "Incident · Airverse Console";

describe("the title of what stands in for a page", () => {
  beforeEach(() => {
    document.title = ASKED_FOR;
  });

  it("says that the page was not found", () => {
    render(<NotFound />);
    expect(document.title).toBe("Page not found · Airverse Console");
  });

  it("says that the page could not be loaded", () => {
    render(<ErrorScreen error={null} retry={() => undefined} />);
    expect(document.title).toBe("This page could not be loaded · Airverse Console");
  });

  it("gives the title back when the next page has the same", () => {
    const { unmount } = render(<TabTitle title="Page not found · Airverse Console" />);
    unmount();
    expect(document.title).toBe(ASKED_FOR);
  });

  it("leaves the title of the next page alone", () => {
    const { unmount } = render(<TabTitle title="Page not found · Airverse Console" />);
    document.title = "Apps · Airverse Console";
    unmount();
    expect(document.title).toBe("Apps · Airverse Console");
  });
});
