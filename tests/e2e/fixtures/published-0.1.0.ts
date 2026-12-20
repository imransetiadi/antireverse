// The published 0.1.0 code of Guard and Shield (slice 18i, step E): see published.ts, which serves every release.
import { loadReleased, releasedCommit } from "./published.ts";

/** The commit the 0.1.0 release record names. */
export const publishedCommit = (): string => releasedCommit("0.1.0");

/** Imports Guard 0.1.0 and Shield 0.1.0 from the released commit. `close()` removes the temporary folder. */
export const loadPublished = () => loadReleased("0.1.0");
