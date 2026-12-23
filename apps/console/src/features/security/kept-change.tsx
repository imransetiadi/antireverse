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
 */
interface Kept {
  /** Where the person was, with the confirmation that was open (`?promote=…`). */
  address: string;
  /** What the form is about: its hidden fields. A form that has others now is about something else. */
  about: string;
  fields: Field[];
  button: string;
}
interface Field {
  /** Name, type and value of a choice, or name, type and position among those of the same name. */
  key: string;
  value: string;
  checked: boolean;
}
type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

const STEP_UP = "/step-up";
/** A field may bring others (an action its limit): so often is looked for those that were not there yet. */
const ROUNDS = 5;

/** The form that was sent last, until something else is done. */
let kept: Kept | null = null;
/** The person has confirmed and is on the way back. */
let confirmed = false;

function controlsOf(form: HTMLFormElement): { hidden: [string, string][]; shown: Map<string, Control> } {
  const hidden: [string, string][] = [];
  const shown = new Map<string, Control>();
  for (const control of form.elements) {
    const isControl =
      control instanceof HTMLInputElement ||
      control instanceof HTMLSelectElement ||
      control instanceof HTMLTextAreaElement;
    // Next.js adds fields of its own to a form that works without script; their names begin with `$`.
    if (!isControl || control.name === "" || control.name.startsWith("$")) continue;
    if (control.type === "hidden") {
      hidden.push([control.name, control.value]);
      continue;
    }
    const choice = control.type === "checkbox" || control.type === "radio";
    let key = `${control.name} ${control.type} ${choice ? control.value : ""}`;
    while (shown.has(key)) key += "+";
    shown.set(key, control);
  }
  return { hidden, shown };
}

/** The name of a button; in a row it says which row it is about. */
const nameOf = (button: Element | null): string =>
  button?.getAttribute("aria-label") ?? button?.textContent?.replace(/\s+/g, " ").trim() ?? "";

/** The form of the page that `change` was sent from: about the same, with the same button and the most of its fields. */
function formOf(change: Kept): HTMLFormElement | undefined {
  let [found, most]: [HTMLFormElement | undefined, number] = [undefined, -1];
  for (const form of document.forms) {
    const { hidden, shown } = controlsOf(form);
    if (JSON.stringify(hidden) !== change.about) continue;
    if (![...form.elements].some((each) => each.tagName === "BUTTON" && nameOf(each) === change.button)) continue;
    const known = change.fields.filter(({ key }) => shown.has(key)).length;
    if (known > most && (known > 0 || change.fields.length === 0)) [found, most] = [form, known];
  }
  return found;
}

function keep(form: HTMLFormElement, button: HTMLElement | null): Kept | null {
  const { hidden, shown } = controlsOf(form);
  const controls = [...shown];
  // A form that asks for a secret is not remembered, not even here.
  if (controls.some(([, { type }]) => type === "password" || type === "file")) return null;
  return {
    address: `${location.pathname}${location.search}`,
    about: JSON.stringify(hidden),
    fields: controls.map(([key, control]) => ({
      key,
      value: control.value,
      checked: control instanceof HTMLInputElement && control.checked,
    })),
    button: nameOf(button),
  };
}

/** The person has confirmed who they are: where to go back to, when it is known better than by the page that asked. */
export function confirmedChange(): string | null {
  confirmed = true;
  return kept?.address ?? null;
}

/** As if the person had typed or chosen it, so that the page hears of it. */
function setControl(control: Control, { value, checked }: Field): void {
  if (control instanceof HTMLInputElement && (control.type === "checkbox" || control.type === "radio")) {
    if (control.checked !== checked && (checked || control.type === "checkbox")) control.click();
    return;
  }
  if (control.value === value) return;
  // React keeps the last value that it wrote; the setter of the element itself goes past it.
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(control), "value")?.set?.call(control, value);
  for (const type of ["input", "change"]) control.dispatchEvent(new Event(type, { bubbles: true }));
}

async function fill(form: HTMLFormElement, fields: readonly Field[]): Promise<void> {
  let missing = [...fields];
  for (let round = 0; round < ROUNDS && missing.length > 0; round += 1) {
    if (round > 0) await new Promise((done) => setTimeout(done));
    missing = missing.filter((field) => {
      const control = controlsOf(form).shown.get(field.key);
      if (control) setControl(control, field);
      return !control;
    });
  }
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
    // Another button or link: what comes of it is not about the form that was sent before.
    const onClick = ({ target }: MouseEvent) => {
      if (!onStepUp() && target instanceof Element && target.closest("button, a")) kept = null;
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
    const [change, back] = [kept, confirmed];
    kept = null;
    confirmed = false;
    if (!back) return setNotice(null);
    const form = change && formOf(change);
    const place = document.createElement("div");
    place.className = "w-full basis-full";
    if (form) {
      for (let around = form.closest("details"); around; around = around.parentElement?.closest("details") ?? null)
        around.open = true;
      void fill(form, change.fields);
      // A form in a row of a table has no room for a sentence; the confirmation that opens in one has.
      const table = form.closest("[role=alertdialog]")
        ? null
        : (form.closest(".overflow-x-auto") ?? form.closest("table"));
      if (table) table.before(place);
      else form.prepend(place);
    } else document.getElementById("content")?.prepend(place);
    setNotice({ place, text: form ? t("stepup.back", { button: change.button }) : t("stepup.back.gone") });
    return () => place.remove();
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
