// Slice 46: a sensitive change that sent the person to "Confirm it is you" is there again when they come back: the same
// form, filled in as it was, and a sentence that says that nothing has been changed yet. Nothing is sent by itself.
import { RETENTION_FIXED_DAYS } from "@antireverse/protocol";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { type ReactNode, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const router = vi.hoisted(() => ({ replace: vi.fn(), path: "/" }));
vi.mock("next/navigation", () => ({ useRouter: () => router, usePathname: () => router.path }));
vi.mock("@/app/actions.ts", () => ({
  startStepUpCodeAction: async () => ({ ok: true }),
  finishStepUpCodeAction: async ({ code, next }: { code: string; next: string }) =>
    code === "123456" ? { ok: true, next } : { ok: false, message: "That code is wrong." },
  startStepUpAction: async () => ({ ok: false, message: "" }),
  finishStepUpAction: async () => ({ ok: false, message: "" }),
  updateRetentionAction: async () => null,
  eraseSubjectAction: async () => null,
}));

import { RetentionSettings } from "@/features/data-controls/retention-settings.tsx";
import { SubjectRequest } from "@/features/data-controls/subject-request.tsx";
import { KeptChange } from "@/features/security/kept-change.tsx";
import { StepUpPanel } from "@/features/security/step-up-panel.tsx";

const NOTICE = /Nothing has been changed yet/;
const AGAIN = /Make the change again/;
const sent = vi.fn();

/** The page `path` of the Console, inside the layout that stays when a link is followed; `session` is who sees it. */
function open(path: string, page: ReactNode, session = "org_1 usr_1"): void {
  router.path = path.replace(/\?.*/, "");
  window.history.replaceState(null, "", path);
  const tree = (
    <>
      <main id="content" data-session={session}>
        {page}
      </main>
      <KeptChange />
    </>
  );
  if (shown === null) shown = render(tree);
  else shown.rerender(tree);
}
let shown: ReturnType<typeof render> | null = null;

/** A form as the Console's: hidden fields say what it is about. Its button does what an action does: it sends. */
function Change({ id = "one", children, button = "Promote to enforce" }: ChangeProps) {
  return (
    <form
      data-testid={id}
      onSubmit={(event) => {
        event.preventDefault();
        sent(id);
      }}
    >
      <input type="hidden" name="ruleId" value={id} />
      {children}
      <button type="submit">{button}</button>
    </form>
  );
}
interface ChangeProps {
  id?: string;
  children?: ReactNode;
  button?: string;
}
const reason = <input aria-label="Reason" name="reason" />;

/** Every kind of field; the action brings one more. */
function Fields() {
  const [kind, setKind] = useState("block");
  const [name, setName] = useState("");
  return (
    <Change>
      <input aria-label="Name" name="name" value={name} onChange={(event) => setName(event.target.value)} />
      <select aria-label="Action" name="action" value={kind} onChange={(event) => setKind(event.target.value)}>
        <option value="block">Block</option>
        <option value="throttle">Throttle</option>
      </select>
      {kind === "throttle" ? <input aria-label="Limit" name="limit" defaultValue="10" /> : null}
      <input type="checkbox" aria-label="GET" name="methods" value="GET" defaultChecked />
      <input type="checkbox" aria-label="POST" name="methods" value="POST" />
      <input type="radio" aria-label="Day" name="ttl" value="day" defaultChecked />
      <input type="radio" aria-label="Week" name="ttl" value="week" />
      <textarea aria-label="Note" name="note" />
      <output>{`${kind} ${name}`}</output>
    </Change>
  );
}

/** Confirms by the emailed code, on the page of a step-up. */
async function confirm(next = "/policy"): Promise<string> {
  open("/step-up", <StepUpPanel next={next} hasPasskeys={false} />);
  fireEvent.click(screen.getByRole("button", { name: "Email me a code" }));
  fireEvent.change(await screen.findByLabelText("Code of six digits"), { target: { value: "123456" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(router.replace).toHaveBeenCalled());
  return router.replace.mock.lastCall?.[0];
}
const press = (name: string | RegExp = "Promote to enforce") => fireEvent.click(screen.getByRole("button", { name }));

beforeEach(() => {
  router.replace.mockClear();
  sent.mockClear();
  shown = null;
});
afterEach(() => cleanup());

describe("a change that needs a confirmation", () => {
  it("is there again afterwards, filled in, and is not sent by itself", async () => {
    const page = <Change>{reason}</Change>;
    open("/policy?promote=one", page);
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Nobody outside may read it" } });
    press();
    expect(sent).toHaveBeenCalledTimes(1);

    // Back to the open confirmation, not to the plain page that the action names.
    expect(await confirm("/policy")).toBe("/policy?promote=one");
    open("/policy?promote=one", page);
    expect((await screen.findByLabelText<HTMLInputElement>("Reason")).value).toBe("Nobody outside may read it");
    const notice = screen.getByText(NOTICE);
    expect(notice.textContent).toContain("press “Promote to enforce” again");
    expect(screen.getByTestId("one").contains(notice)).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(notice));
    expect(sent).toHaveBeenCalledTimes(1);

    // The sentence is about the change that was not made: it goes with the next press.
    press();
    expect(sent).toHaveBeenCalledTimes(2);
    await waitFor(() => expect(screen.queryByText(NOTICE)).toBeNull());
  });

  it("finds its own form among others like it", async () => {
    const page = (
      <>
        <Change id="one">{reason}</Change>
        <Change id="two">
          <input aria-label="Reason of two" name="reason" />
        </Change>
      </>
    );
    open("/policy", page);
    fireEvent.change(screen.getByLabelText("Reason of two"), { target: { value: "Second" } });
    fireEvent.click(screen.getByTestId("two").querySelector("button") as HTMLElement);
    open("/policy", await confirm().then(() => page));
    expect((await screen.findByLabelText<HTMLInputElement>("Reason of two")).value).toBe("Second");
    expect(screen.getByLabelText<HTMLInputElement>("Reason").value).toBe("");
    expect(screen.getByTestId("two").textContent).toMatch(NOTICE);
  });

  it("knows a form without hidden fields by its fields and its button", async () => {
    const page = (
      <>
        <form>
          <button type="submit">Sign out</button>
        </form>
        <form>
          <input aria-label="Find" name="email" type="email" />
          <button type="submit">Search</button>
        </form>
        <form
          onSubmit={(event) => {
            event.preventDefault();
          }}
        >
          <input aria-label="Email address" name="email" type="email" />
          <button type="submit">Invite</button>
        </form>
      </>
    );
    open("/settings/members", page);
    fireEvent.change(screen.getByLabelText("Email address"), { target: { value: "ada@example.com" } });
    press("Invite");
    await confirm("/settings/members");
    open("/settings/members", page);
    expect((await screen.findByText(NOTICE)).textContent).toContain("press “Invite” again");
    expect(screen.getByLabelText<HTMLInputElement>("Email address").value).toBe("ada@example.com");
    expect(screen.getByLabelText<HTMLInputElement>("Find").value).toBe("");
  });

  it("stands above a table when the form is a button in a row, and says which row", async () => {
    const page = (
      <div data-testid="region" className="overflow-x-auto">
        <table>
          <tbody>
            {["ada", "bob"].map((name) => (
              <tr key={name}>
                <td>
                  <form onSubmit={(event) => event.preventDefault()}>
                    <input type="hidden" name="member" value={name} />
                    <button type="submit" aria-label={`Remove ${name}`}>
                      Remove
                    </button>
                  </form>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
    open("/settings/members", page);
    press("Remove bob");
    await confirm("/settings/members");
    open("/settings/members", page);
    const notice = await screen.findByText(NOTICE);
    // By the words on the button, which are the same in every row, and by the name that says which.
    expect(notice.textContent).toContain("press “Remove” again (Remove bob)");
    expect(screen.getByTestId("region").contains(notice)).toBe(false);
    expect(screen.getByTestId("region").previousElementSibling?.contains(notice)).toBe(true);
  });

  it("has every kind of field as it was, those that another one brings as well", async () => {
    open("/policy", <Fields key="before" />);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Login" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "throttle" } });
    fireEvent.change(screen.getByLabelText("Limit"), { target: { value: "25" } });
    fireEvent.click(screen.getByLabelText("GET"));
    fireEvent.click(screen.getByLabelText("POST"));
    fireEvent.click(screen.getByLabelText("Week"));
    fireEvent.change(screen.getByLabelText("Note"), { target: { value: "two\nlines" } });
    press();
    await confirm();
    open("/policy", <Fields key="after" />);
    expect((await screen.findByLabelText<HTMLInputElement>("Limit")).value).toBe("25");
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("throttle Login"));
    const checked = (name: string) => screen.getByLabelText<HTMLInputElement>(name).checked;
    expect([checked("GET"), checked("POST"), checked("Day"), checked("Week")]).toEqual([false, true, false, true]);
    expect(screen.getByLabelText<HTMLTextAreaElement>("Note").value).toBe("two\nlines");
    expect(sent).toHaveBeenCalledTimes(1);
  });

  it("opens what the form is folded into", async () => {
    const page = (
      <details>
        <summary>Switches</summary>
        <details>
          <summary>Turn on safe mode…</summary>
          <Change>{reason}</Change>
        </details>
      </details>
    );
    open("/policy", page);
    press();
    await confirm();
    open("/policy", <div>{page}</div>);
    await screen.findByText(NOTICE);
    expect([...document.querySelectorAll("details")].map((each) => each.open)).toEqual([true, true]);
  });

  it("says that nothing was changed when the form is not there any more, or is about something else now", async () => {
    open("/policy", <Change>{reason}</Change>);
    press();
    await confirm();
    open("/policy", <Change id="other">{reason}</Change>);
    const notice = await screen.findByText(NOTICE);
    expect(notice.textContent).toContain("Make the change again");
    expect(screen.getByTestId("other").contains(notice)).toBe(false);
    expect(document.getElementById("content")?.contains(notice)).toBe(true);
  });

  it("says it too when the change was a button without a form", async () => {
    // The form of another change, sent before, is not what the person was asked to confirm.
    open(
      "/settings/security",
      <>
        <Change>{reason}</Change>
        <button type="button">Add passkey</button>
      </>,
    );
    press();
    press("Add passkey");
    expect(await confirm("/settings/security")).toBe("/settings/security");
    open("/settings/security", <Change>{reason}</Change>);
    expect((await screen.findByText(NOTICE)).textContent).toContain("Make the change again");
  });

  it("forgets the form when the person goes elsewhere without confirming, and says nothing", async () => {
    const page = <Change>{reason}</Change>;
    open("/policy", page);
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Old" } });
    press();
    open("/step-up", <StepUpPanel next="/policy" hasPasskeys={false} />);
    open("/apps", <p>Apps</p>);
    open("/policy", page);
    await act(async () => {});
    expect(screen.queryByText(NOTICE)).toBeNull();
    expect(screen.getByLabelText<HTMLInputElement>("Reason").value).toBe("");
    // A later confirmation of something else does not bring it back.
    expect(await confirm("/settings/keys")).toBe("/settings/keys");
  });

  it("asks again for a secret and for what confirms the change itself, and says so", async () => {
    const page = (
      <Change>
        {reason}
        <input type="password" aria-label="Admin key" name="key" />
        <input type="file" aria-label="Signed rules" name="rules" />
        <input data-ask-again="" aria-label="Type production to confirm" name="typed" />
        <input data-ask-again="" type="checkbox" aria-label="I declare" name="declared" />
      </Change>
    );
    open("/policy", page);
    const value = (name: string) => screen.getByLabelText<HTMLInputElement>(name).value;
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Seen" } });
    fireEvent.change(screen.getByLabelText("Admin key"), { target: { value: "ark_admin_x" } });
    fireEvent.change(screen.getByLabelText("Type production to confirm"), { target: { value: "production" } });
    fireEvent.click(screen.getByLabelText("I declare"));
    press();
    await confirm();
    open("/policy", page);
    const notice = await screen.findByText(NOTICE);
    expect(notice.textContent).toContain(
      "fill in what is empty, check the rest, then press “Promote to enforce” again",
    );
    expect([value("Reason"), value("Admin key"), value("Type production to confirm")]).toEqual(["Seen", "", ""]);
    expect(screen.getByLabelText<HTMLInputElement>("I declare").checked).toBe(false);
  });

  it("goes back without the word about what was done before", async () => {
    open("/settings/keys?confirm=one&notice=revoked", <Change>{reason}</Change>);
    press();
    expect(await confirm("/settings/keys")).toBe("/settings/keys?confirm=one");
    open("/settings/data?done=cancelled", <Change>{reason}</Change>);
    press();
    expect(await confirm("/settings/data")).toBe("/settings/data");
  });

  it("does not bring back a change whose choice is not offered any more", async () => {
    const page = (apps: string[]) => (
      <Change key={apps.length}>
        <input aria-label="Key name" name="name" />
        <select aria-label="Reaches" name="app">
          <option value="">The whole Organization</option>
          {apps.map((app) => (
            <option key={app}>{app}</option>
          ))}
        </select>
      </Change>
    );
    open("/settings/keys", page(["shop-web"]));
    fireEvent.change(screen.getByLabelText("Key name"), { target: { value: "ci" } });
    fireEvent.change(screen.getByLabelText("Reaches"), { target: { value: "shop-web" } });
    press();
    await confirm("/settings/keys");
    open("/settings/keys", page([]));
    await screen.findByText(AGAIN);
    expect(screen.getByLabelText<HTMLInputElement>("Key name").value).toBe("");
    expect(screen.getByLabelText<HTMLSelectElement>("Reaches").selectedIndex).toBe(0);
  });

  it("shows nobody what another person typed, or the same person in another Organization", async () => {
    const page = <Change>{reason}</Change>;
    open("/policy", page, "org_1 usr_1");
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Between us" } });
    press();
    await confirm();
    open("/policy", page, "org_1 usr_2");
    await screen.findByText(AGAIN);
    expect(screen.getByLabelText<HTMLInputElement>("Reason").value).toBe("");
  });

  it("says nothing on another page than the one it leads back to", async () => {
    const page = <Change>{reason}</Change>;
    open("/policy", page);
    press();
    await confirm();
    open("/incidents", page);
    await act(async () => {});
    expect(screen.queryByText(NOTICE)).toBeNull();
  });

  it("takes the sentence away with the next press, of a button without a form as well", async () => {
    const page = <button type="button">Add passkey</button>;
    open("/settings/security", page);
    press("Add passkey");
    await confirm("/settings/security");
    open("/settings/security", page);
    await screen.findByText(AGAIN);
    press("Add passkey");
    await waitFor(() => expect(screen.queryByText(NOTICE)).toBeNull());
  });

  it("forgets the form when a link was followed since", async () => {
    const page = (
      <>
        <Change>{reason}</Change>
        <a href="#elsewhere">Elsewhere</a>
      </>
    );
    open("/policy?promote=one", page);
    press();
    fireEvent.click(screen.getByRole("link"));
    expect(await confirm("/policy")).toBe("/policy");
  });

  it("stands at the top of a confirmation, in a table too, so that the question is read after it", async () => {
    const page = (
      <div className="overflow-x-auto">
        <table>
          <tbody>
            <tr>
              <td>
                <div role="alertdialog" aria-label="Promote?">
                  <p>Promote to enforce in production?</p>
                  <Change>{reason}</Change>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    );
    open("/policy", page);
    press();
    await confirm();
    open("/policy", page);
    const notice = await screen.findByText(NOTICE);
    expect(screen.getByRole("alertdialog").firstElementChild?.contains(notice)).toBe(true);
  });

  it("takes the form that has the most of the fields, and looks past the fields that Next.js adds", async () => {
    const page = (round: string) => (
      <>
        <form>
          <input aria-label="Old address" name="email" />
          <button type="submit">Invite</button>
        </form>
        <form onSubmit={(event) => event.preventDefault()}>
          <input type="hidden" name="$ACTION_KEY" value={round} />
          <input aria-label="Address" name="email" />
          <input aria-label="Note" name="note" />
          <button type="submit">Invite</button>
        </form>
      </>
    );
    const button = () => screen.getAllByRole("button", { name: "Invite" })[1] as HTMLElement;
    open("/settings/members", page("a"));
    fireEvent.change(screen.getByLabelText("Address"), { target: { value: "ada@example.com" } });
    fireEvent.click(button());
    await confirm("/settings/members");
    open("/settings/members", page("b"));
    await screen.findByText(NOTICE);
    expect(screen.getByLabelText<HTMLInputElement>("Address").value).toBe("ada@example.com");
    expect(screen.getByLabelText<HTMLInputElement>("Old address").value).toBe("");
  });

  it("is not confirmed by a wrong code", async () => {
    open("/policy", <Change>{reason}</Change>);
    press();
    open("/step-up", <StepUpPanel next="/policy" hasPasskeys={false} />);
    press("Email me a code");
    fireEvent.change(await screen.findByLabelText("Code of six digits"), { target: { value: "000000" } });
    press("Confirm");
    await screen.findByText("That code is wrong.");
    expect(router.replace).not.toHaveBeenCalled();
    open("/policy", <Change>{reason}</Change>);
    await act(async () => {});
    expect(screen.queryByText(NOTICE)).toBeNull();
  });
});

// The two confirmations of the Console that a press opens in the page, without an address of their own.
describe("a confirmation that the page itself had opened", () => {
  const settings = (key: string) => (
    <RetentionSettings key={key} retention={{ event_retention_days: 30, ...RETENTION_FIXED_DAYS }} lastRun={null} />
  );

  it("is open again for the same period, with the reason", async () => {
    open("/settings/data", settings("before"));
    fireEvent.change(screen.getByTestId("retention-select"), { target: { value: "7" } });
    fireEvent.submit(screen.getByTestId("retention-select").closest("form") as HTMLFormElement);
    fireEvent.change(await screen.findByTestId("confirm-reason"), { target: { value: "Less is kept" } });
    press("Shorten retention");
    await confirm("/settings/data");
    open("/settings/data", settings("after"));
    const notice = await screen.findByText(NOTICE);
    expect(screen.getByTestId("retention-confirm").contains(notice)).toBe(true);
    expect(screen.getByTestId<HTMLInputElement>("confirm-reason").value).toBe("Less is kept");
    expect(screen.getByTestId<HTMLSelectElement>("retention-select").value).toBe("7");
  });

  const query = { step: undefined, done: undefined, blocked: false, subjectExport: undefined };
  it("is open again for the same person's data, and the hash is in no address", async () => {
    const hash = `iph_${"a".repeat(32)}`;
    open("/settings/data", <SubjectRequest key="before" query={query} />);
    fireEvent.change(screen.getByTestId("subject-field"), { target: { value: hash } });
    fireEvent.click(screen.getByTestId("subject-erase"));
    fireEvent.change(await screen.findByTestId("confirm-reason"), { target: { value: "They asked" } });
    fireEvent.click(screen.getByTestId("confirm-submit"));
    expect(await confirm("/settings/data")).toBe("/settings/data");
    open("/settings/data", <SubjectRequest key="after" query={query} />);
    const notice = await screen.findByText(NOTICE);
    expect(screen.getByTestId("subject-confirm").contains(notice)).toBe(true);
    expect(screen.getByTestId<HTMLInputElement>("confirm-reason").value).toBe("They asked");
    expect(screen.getByTestId<HTMLInputElement>("subject-field").value).toBe(hash);
  });
});
