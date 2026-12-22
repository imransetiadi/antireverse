const rounds = new WeakMap<object, number>();
let last = 0;

/**
 * A number per action state, for a form's `key`: every answer mounts the fields anew, with what the action sent back
 * as their first values. A key made of the values themselves stays the same when two refusals in a row are equal; the
 * fields then stay mounted, and React's reset of the form puts a select back to its first option.
 */
export function roundOf(state: object | null): number {
  if (state === null) return 0;
  let round = rounds.get(state);
  if (round === undefined) {
    last += 1;
    round = last;
    rounds.set(state, round);
  }
  return round;
}
