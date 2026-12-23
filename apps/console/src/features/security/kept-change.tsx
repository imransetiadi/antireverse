"use client";

import { usePathname } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { t } from "@/lib/t.ts";

/**
 * Slice 46: a sensitive change that the API answers with "confirm who you are" sends the person to /step-up, and the
 * page they had filled in is gone. What they had sent is kept here meanwhile, for every form of the Console alike
 * (Jev kept_in_page_memory, 0.67): in the memory of this page only, never in an address, a cookie or storage. When they
 * come back it is filled in again, and nothing is sent: they press the button themselves.
 *
 * What a form needs for it: hidden fields that say what it is about, and an `aria-label` that says so on a button in a
 * row. A field in which the person confirms the change itself (a name typed, a declaration) or gives a secret has
 * `data-ask-again`: it stays empty, as after any other refusal (Jev all_confirmations_again, 0.79).
 */
interface Kept {
  /** Where the person was, with the confirmation that was open (`?promote=…`). */
  address: string;
  /** The Organization and the person of that page, as AppShell writes them. */
  session: string;
  /** What the form is about: its hidden fields. A form that has others now is about something else. */
  about: [string, string][];
  fields: Field[];
  /** Something had been typed or ticked that is asked for again. */
  asked: boolean;
  /** The words on the button, and its name, which in a row says which row it is about. */
  button: { text: string; name: string };
}
interface Field {
  /** Name, type and value of a choice, or name, type and position among those of the same name. */
  key: string;
  value: string;
  /** Null for what is not a box to tick. */
  checked: boolean | null;
}
type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

const STEP_UP = "/step-up";
/** What an address says about the change before this one: "Key revoked." is not true of the one that was refused. */
const ONE_TIME = ["notice", "done", "blocked", "subject_export"];
/** A field may bring others (an action its limit), a page opens its step: so often is looked again. */
const ROUNDS = 5;

/** The form that was sent last, until something else is done. */
let kept: Kept | null = null;
/** The person has confirmed and is on the way back to this path. */
let backTo: string | null = null;
/** The steps that the page can open: see useKeptStep. */
const steps = new Set<(about: Readonly<Record<string, string>>) => void>();

const nextTask = () => new Promise((done) => setTimeout(done));
const sessionOfPage = (): string => document.getElementById("content")?.dataset.session ?? "";
const isChoice = (control: Control): control is HTMLInputElement =>
  control.type === "checkbox" || control.type === "radio";
const isAsked = ({ type, dataset }: Control): boolean =>
  type === "password" || type === "file" || dataset.askAgain !== undefined;

function controlsOf(form: HTMLFormElement): { about: [string, string][]; shown: Map<string, Control> } {
  const about: [string, string][] = [];
  const shown = new Map<string, Control>();
  for (const control of form.elements) {
    const isControl =
      control instanceof HTMLInputElement ||
      control instanceof HTMLSelectElement ||
      control instanceof HTMLTextAreaElement;
    // Next.js adds fields of its own to a form that works without script; their names begin with `$`.
    if (!isControl || control.name === "" || control.name.startsWith("$")) continue;
    if (control.type === "hidden") {
      about.push([control.name, control.value]);
      continue;
    }
    let key = `${control.name} ${control.type} ${isChoice(control) ? control.value : ""}`;
    while (shown.has(key)) key += "+";
    shown.set(key, control);
  }
  return { about, shown };
}

const fieldsOf = (shown: Map<string, Control>): Field[] =>
  [...shown]
    .filter(([, control]) => !isAsked(control))
    .map(([key, control]) => ({ key, value: control.value, checked: isChoice(control) ? control.checked : null }));

const textOf = (button: Element | null): string => button?.textContent?.replace(/\s+/g, " ").trim() ?? "";
const nameOf = (button: Element | null): string => button?.getAttribute("aria-label") ?? textOf(button);

/** The form of the page that `change` was sent from: about the same, with the same button and the most of its fields. */
function formOf(change: Kept): HTMLFormElement | null {
  let [found, most]: [HTMLFormElement | null, number] = [null, -1];
  for (const form of document.forms) {
    const { about, shown } = controlsOf(form);
    if (JSON.stringify(about) !== JSON.stringify(change.about)) continue;
    const buttons = [...form.elements].filter((each) => each.tagName === "BUTTON");
    if (!buttons.some((button) => nameOf(button) === change.button.name)) continue;
    const known = change.fields.filter(({ key }) => shown.has(key)).length;
    if (known > most && (known > 0 || change.fields.length === 0)) [found, most] = [form, known];
  }
  return found;
}

function keep(form: HTMLFormElement, button: HTMLElement | null): Kept {
  const { about, shown } = controlsOf(form);
  const address = new URL(location.href);
  for (const name of ONE_TIME) address.searchParams.delete(name);
  return {
    address: `${address.pathname}${address.search}`,
    session: sessionOfPage(),
    about,
    fields: fieldsOf(shown),
    asked: [...shown.values()].some((each) => isAsked(each) && (isChoice(each) ? each.checked : each.value !== "")),
    button: { text: textOf(button), name: nameOf(button) },
  };
}

/** The person has confirmed who they are: where to go back to, which is `next` unless it is known better here. */
export function confirmedChange(next: string): string {
  const to = kept?.address ?? next;
  backTo = to.replace(/[?#].*/, "");
  return to;
}

/**
 * For a confirmation that a press opens in the page and that has no address of its own: `open` is called with the hidden
 * fields of the form that is to be brought back, and opens the step if they are its own.
 */
export function useKeptStep(open: (about: Readonly<Record<string, string>>) => void): void {
  useEffect(() => {
    steps.add(open);
    return () => {
      steps.delete(open);
    };
  });
}

/** As if the person had typed or chosen it, so that the page hears of it. False when there is no such choice now. */
function setControl(control: Control, { value, checked }: Field): boolean {
  if (isChoice(control)) {
    if (control.checked !== checked && (checked || control.type === "checkbox")) control.click();
    return true;
  }
  if (control.value === value) return true;
  if (control instanceof HTMLSelectElement && ![...control.options].some((each) => each.value === value)) return false;
  // React keeps the last value that it wrote; the setter of the element itself goes past it.
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(control), "value")?.set?.call(control, value);
  for (const type of ["input", "change"]) control.dispatchEvent(new Event(type, { bubbles: true }));
  return true;
}

/** False when something that was sent has no place in the form any more. */
async function fill(form: HTMLFormElement, fields: readonly Field[]): Promise<boolean> {
  let missing = [...fields];
  for (let round = 0; round < ROUNDS && missing.length > 0; round += 1) {
    if (round > 0) await nextTask();
    const { shown } = controlsOf(form);
    missing = missing.filter((field) => {
      const control = shown.get(field.key);
      return !(control && setControl(control, field));
    });
  }
  return !missing.some(({ value, checked }) => checked ?? value !== "");
}

/** The form that `change` was sent from, filled in as it was; null, and nothing filled in, when that is not possible. */
async function bringBack(change: Kept): Promise<HTMLFormElement | null> {
  // Somebody else has signed in meanwhile in another tab, or the same person has opened another Organization.
  if (change.session !== sessionOfPage()) return null;
  for (const open of steps) open(Object.fromEntries(change.about));
  let form = formOf(change);
  for (let round = 1; round < ROUNDS && !form; round += 1) {
    await nextTask();
    form = formOf(change);
  }
  if (!form) return null;
  const before = fieldsOf(controlsOf(form).shown);
  if (await fill(form, change.fields)) return form;
  // A key for one App must not become a key for the whole Organization because the App is not in the list.
  await fill(form, before);
  return null;
}

/** Above the question of a confirmation; above a table, for a button in a row has no room for a sentence. */
function show(place: HTMLElement, form: HTMLFormElement | null): void {
  const step = form?.closest("[role=alertdialog]");
  const table = form?.closest(".overflow-x-auto") ?? form?.closest("table");
  if (!step && table) table.before(place);
  else (step ?? form ?? document.getElementById("content"))?.prepend(place);
  for (let around = form?.closest("details"); around; around = around.parentElement?.closest("details"))
    around.open = true;
}

function textFor(change: Kept): string {
  const { text, name } = change.button;
  const which = name === text ? "" : ` (${name})`;
  return t(change.asked ? "stepup.back.again" : "stepup.back", { button: text, which });
}

/** Keeps the change that was sent last while the person confirms who they are, and brings it back. In the root layout. */
export function KeptChange() {
  const path = usePathname();
  const [notice, setNotice] = useState<{ place: HTMLElement; text: string } | null>(null);
  const ref = useRef<HTMLParagraphElement>(null);

  useEffect(() => {
    const onStepUp = () => location.pathname === STEP_UP;
    const onSubmit = ({ target, submitter }: SubmitEvent) => {
      if (onStepUp() || !(target instanceof HTMLFormElement)) return;
      kept = keep(target, submitter);
      setNotice(null);
    };
    // Another button or link: what comes of it is not about the form that was sent before, and what the sentence says
    // may not be true after it.
    const onClick = ({ target }: MouseEvent) => {
      if (onStepUp() || !(target instanceof Element) || !target.closest("button, a")) return;
      kept = null;
      setNotice(null);
    };
    document.addEventListener("submit", onSubmit, true);
    document.addEventListener("click", onClick, true);
    return () => {
      document.removeEventListener("submit", onSubmit, true);
      document.removeEventListener("click", onClick, true);
    };
  }, []);

  useEffect(() => {
    if (path === STEP_UP) return;
    const [change, isBack] = [kept, backTo === path];
    kept = null;
    backTo = null;
    if (!isBack) return setNotice(null);
    const place = document.createElement("div");
    place.className = "w-full basis-full";
    let isHere = true;
    void (async () => {
      const form = change && (await bringBack(change));
      if (!isHere) return;
      show(place, form);
      setNotice({ place, text: form ? textFor(change) : t("stepup.back.gone") });
    })();
    return () => {
      isHere = false;
      place.remove();
    };
  }, [path]);

  // It is read first, and a second press of Enter on "Confirm" sends nothing.
  useEffect(() => {
    if (notice) ref.current?.focus();
  }, [notice]);

  if (notice === null) return null;
  return createPortal(
    <p
      ref={ref}
      tabIndex={-1}
      data-testid="kept-change"
      className="rounded-card border border-sev-medium p-3 body-4 text-fg"
    >
      {notice.text}
    </p>,
    notice.place,
  );
}
