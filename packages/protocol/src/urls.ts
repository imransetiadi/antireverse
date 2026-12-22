// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
// Text cut without a regular expression that starts again at every character: `/\/+$/` and `/[?#].*$/` take time
// quadratic in the length of the text (slice 31c; the static analysis of CI reports them).

/** `text` without the slashes at its end: a service address that paths are appended to. */
export function withoutTrailingSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 47) end -= 1;
  return text.slice(0, end);
}

/** The part of a request target before its query and fragment. */
export function withoutQuery(target: string): string {
  const end = target.search(/[?#]/);
  return end === -1 ? target : target.slice(0, end);
}
