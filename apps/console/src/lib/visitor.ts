import "server-only";
import { parseAddress } from "@antireverse/protocol";
import { headers } from "next/headers";

// The address of the visitor a sign-in code is asked for, which the Console forwards to the API
// (`CLIENT_ADDRESS_HEADER`): the API counts each client network against a daily cap, and every request it gets from
// the Console comes from the Console's own address. The last entry of X-Forwarded-For is the one written by the hop
// nearest the Console: the proxy in front of it, or Next.js itself (from the socket) when nothing is in front and the
// request carried no such header. A Console reached directly, without a proxy that writes the header, takes what the
// visitor sent: see OPERATION.md.

/** The last entry of an X-Forwarded-For value, when it is one IPv4 or IPv6 address; undefined otherwise. */
export function visitorAddressFrom(forwardedFor: string | null): string | undefined {
  if (forwardedFor === null) return undefined;
  const last = forwardedFor.split(",").at(-1)?.trim() ?? "";
  return parseAddress(last) === null ? undefined : last;
}

/** The visitor's address of the request being handled, or undefined when it is not known. */
export async function visitorAddress(): Promise<string | undefined> {
  return visitorAddressFrom((await headers()).get("x-forwarded-for"));
}
