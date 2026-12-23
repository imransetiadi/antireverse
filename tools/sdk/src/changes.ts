// The list of changes (slice 45): CHANGELOG.md at the root is written once for the three released packages, and each
// tarball carries the part about its own (Jev one_file_in_each_tarball, 0.81). It is read here and nowhere else, and
// strictly: a version that does not say what changed in every package cannot be built into a release, because what is
// published cannot be corrected.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { REPO_ROOT } from "../../gate/src/paths.ts";
import { PUBLIC_REPOSITORY, RELEASED_PACKAGES, type SdkPackage } from "./packages.ts";

export const CHANGES_FILE = "CHANGELOG.md";
/** What concerns everybody who upgrades, whichever packages are installed. Optional; the packages' parts are not. */
const UPGRADING = "Upgrading";
const VERSION = /^\d+\.\d+\.\d+$/;
/** A link to a file of the repository, which a reader of the tarball does not have. */
const RELATIVE_LINK = /\]\((?!https:\/\/)([^)]*)\)/;
/** The headings of a list: its title, the versions and their parts. */
const HEADING = /^(?:# \D|## \S|### \S)/;
/** HTML (a comment as well) and links whose address stands elsewhere: what they hold escapes the reading below. */
const HIDDEN = /<[a-z!/]|^ *\[[^\]]+\]:|\]\[/im;
/** An unfinished merge, an unfinished text, and a block of code, whose lines may look like headings. */
const UNFINISHED = /^(?:<{7}|={7}|>{7})|\b(?:TODO|TBD|FIXME)\b|```/m;

export interface VersionChanges {
  version: string;
  /** Title of the part → its text, in the order of the file. */
  parts: Map<string, string>;
}

/** The text before the first heading that begins with `mark`, and each heading with the text below it. */
function split(text: string, mark: string): { before: string; sections: { title: string; text: string }[] } {
  const [before = "", ...rest] = `\n${text}`.split(`\n${mark} `);
  return {
    before: before.trim(),
    sections: rest.map((section) => {
      const end = section.indexOf("\n");
      return end === -1
        ? { title: section.trim(), text: "" }
        : { title: section.slice(0, end).trim(), text: section.slice(end).trim() };
    }),
  };
}

/** Refuses what a reader of the tarball could not follow, and what the list is not made of. */
function checkText(list: string): void {
  const unfinished = UNFINISHED.exec(list);
  if (unfinished) throw new Error(`${CHANGES_FILE} has "${unfinished[0]}", which does not belong in it`);
  const text = list.replace(/`[^`\n]*`/g, "``");
  const link = RELATIVE_LINK.exec(text);
  if (link)
    throw new Error(`${CHANGES_FILE} has a link to ${link[1]}: the packages carry it, so write the whole address`);
  const hidden = text.split("\n").find((line) => HIDDEN.test(line));
  if (hidden !== undefined)
    throw new Error(
      `${CHANGES_FILE} has HTML or a link with its address elsewhere, write it as [text](address): ${hidden}`,
    );
  const heading = text.split("\n").find((line) => /^\s*#/.test(line) && !HEADING.test(line));
  if (heading !== undefined) throw new Error(`${CHANGES_FILE} has the heading "${heading}", which is none of a list`);
}

/** Reads the whole list, newest version first. Throws with what is wrong with it. */
export function readChanges(list: string): { head: string; versions: VersionChanges[] } {
  checkText(list);
  const { before: head, sections } = split(list.replaceAll("\r\n", "\n"), "##");
  if (sections.length === 0) throw new Error(`${CHANGES_FILE} names no version`);
  const names = RELEASED_PACKAGES.map((pkg) => pkg.name);
  let newer: string | undefined;
  const versions = sections.map(({ title: version, text }) => {
    if (!VERSION.test(version)) throw new Error(`${CHANGES_FILE}: "${version}" is not a version`);
    if (newer !== undefined && version.localeCompare(newer, "en", { numeric: true }) >= 0)
      throw new Error(`${CHANGES_FILE}: ${version} stands below ${newer}`);
    newer = version;
    const { before, sections: found } = split(text, "###");
    if (before !== "") throw new Error(`${CHANGES_FILE}: ${version} has text outside its parts`);
    const parts = new Map<string, string>();
    for (const part of found) {
      if (part.title !== UPGRADING && !names.includes(part.title))
        throw new Error(`${CHANGES_FILE}: ${version} has a part named "${part.title}"`);
      if (parts.has(part.title)) throw new Error(`${CHANGES_FILE}: ${version} has two parts named "${part.title}"`);
      parts.set(part.title, part.text);
    }
    if (parts.get(UPGRADING) === "") throw new Error(`${CHANGES_FILE}: ${version} has an empty part "${UPGRADING}"`);
    for (const name of names) {
      if (!parts.get(name)) throw new Error(`${CHANGES_FILE}: ${version} does not say what changed in ${name}`);
    }
    return { version, parts };
  });
  return { head, versions };
}

/** What a tarball of `pkg` at `version` carries: the list cut to that package, and where the whole is. */
export function changesFor(
  pkg: SdkPackage,
  version: string,
  list: string = readFileSync(join(REPO_ROOT, CHANGES_FILE), "utf8"),
): string {
  const { head, versions } = readChanges(list);
  const newest = versions[0]?.version;
  if (newest !== version)
    throw new Error(`${CHANGES_FILE} begins with ${newest}, not with ${version}: write what changed in ${version}`);
  const blocks = versions.flatMap((entry) => [
    `## ${entry.version}`,
    ...[UPGRADING, pkg.name].flatMap((title) => {
      const text = entry.parts.get(title);
      return text === undefined ? [] : [`### ${title}`, text];
    }),
  ]);
  const where = `This copy holds what concerns \`${pkg.name}\`. The whole list: ${PUBLIC_REPOSITORY}/blob/main/${CHANGES_FILE}`;
  return `${[head, where, ...blocks].join("\n\n")}\n`;
}
