// Recent objects (slice 34): whether a client asks for an object that it did not ask for a short time ago.
//
// An object is what the parameters of a route name: `/orders/5001` of `/orders/:id`. A client that walks from one to
// the next asks for a new one each time; a page that asks for the same missing one again and again does not. The Event
// says which of the two it was (`request.new_object`), and never which object. For an object that the application gave
// it carries a tag of 16 bits as well (`request.object_tag`, slice 37), so that somebody can count how many different ones
// a client got in an hour, whichever process answered and however often it asked again. The tag is a piece of the hash
// below: only who has the customer's actor key can compute it, and the client is part of it, so it does not say that two
// clients got the same object. Without an actor key there is no tag: Airverse knows no client then, and the tag would tell
// the visits of one from those of another.
//
// What is remembered is a use: the client, the method, the path and the status of the answer. The status belongs to it
// because otherwise a request that is answered with 400 would make the refusal after it an old one. The client is the
// one the actor hash stands for, a whole IPv4 address or the /64 of an IPv6 address.
//
// The table has a fixed size, whatever the traffic: 65,536 places of 8 bytes, half a megabyte, made at the first use.
// A place holds 32 bits of a hash and the second of the last use. The hash picks a group of four places; a new use
// takes the one of its group that was used longest ago. What is dropped is only a use that counts as new once more, and
// one that comes back every few seconds is never the oldest unless thousands of new ones arrive each second. The hash is
// keyed with a secret drawn from the actor key, or without one with 32 random bytes of the process, so that nobody outside
// can choose objects that share a group or a place.
import { createHash, createHmac, randomBytes } from "node:crypto";

/** For how long after its last use an object is not new. */
export const OBJECT_WINDOW_MS = 300_000;
/** Uses remembered at most. */
export const OBJECT_PLACES = 65_536;
/** Places a use can be in. */
const GROUP = 4;

/** What a template has only where it stands for more than one path: a parameter, a wildcard or a regular expression. */
const VARIABLE = /[:*\\+^$]/;

/** Whether the paths of a route template differ in more than spelling. */
export const hasParameter = (route: string): boolean => VARIABLE.test(route);

/**
 * The path as Express's router reads it, so that a client cannot call its own order a new one by another spelling:
 * decoded, without regard to case, without one slash at the end. What only the application takes for the same (`01000`
 * for `1000`) stays another object.
 */
function asRouted(path: string): string {
  let text = path;
  if (path.includes("%")) {
    try {
      text = decodeURIComponent(path);
    } catch {
      // Not decodable: it is itself.
    }
  }
  text = text.toLowerCase();
  return text.length > 1 && text.endsWith("/") ? text.slice(0, -1) : text;
}

export interface ObjectMemory {
  /** Whether the use is new at `now` (milliseconds), and the object's tag. Either way it is remembered from then on. */
  use(client: string, method: string, path: string, status: number, now: number): ObjectUse;
}

export interface ObjectUse {
  isNew: boolean;
  /** 0 to 65,535, the same in every process; null without an actor key: then nobody can count them. */
  tag: number | null;
}

export function createObjectMemory(actorKey: string | null): ObjectMemory {
  const secret =
    actorKey === null ? randomBytes(32) : createHmac("sha256", actorKey).update("airverse/objects/v1").digest();
  let marks: Uint32Array | undefined;
  /** Seconds since the epoch; 0 for an empty place. */
  let times: Uint32Array | undefined;

  return {
    use(client, method, path, status, now) {
      const digest = createHash("sha256")
        .update(secret)
        .update(`${status}\n${method}\n${client}\n${asRouted(path)}`, "utf8")
        .digest();
      // No other piece of the hash leaves the process.
      const tag = actorKey === null ? null : digest.readUInt16LE(8);
      const second = Math.floor(now / 1_000);
      // Without a time there is nothing to remember it by.
      if (!(second > 0 && second <= 0xffffffff)) return { isNew: true, tag };
      marks ??= new Uint32Array(OBJECT_PLACES);
      times ??= new Uint32Array(OBJECT_PLACES);
      const mark = digest.readUInt32LE(0);
      const start = (digest.readUInt32LE(4) % (OBJECT_PLACES / GROUP)) * GROUP;
      let oldest = start;
      for (let place = start; place < start + GROUP; place++) {
        const used = times[place] as number;
        if (used !== 0 && marks[place] === mark) {
          times[place] = second;
          // A clock that stepped back does not make it new.
          return { isNew: (second - used) * 1_000 >= OBJECT_WINDOW_MS, tag };
        }
        if (used < (times[oldest] as number)) oldest = place;
      }
      marks[oldest] = mark;
      times[oldest] = second;
      return { isNew: true, tag };
    },
  };
}
