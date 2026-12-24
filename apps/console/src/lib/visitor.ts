import "server-only";
import { forwardedAddress, type ParsedCidr } from "@antireverse/protocol";
import { headers } from "next/headers";
import { trustedProxies } from "./settings.ts";

// The address of the visitor a call to the API is for, which the Console sends along (`CLIENT_ADDRESS_HEADER`): the API
// counts each client network against its limits, and every request it gets from the Console comes from the Console's own
// address. The last entry of X-Forwarded-For is the one written by the hop nearest the Console: the proxy in front of
// it, or Next.js itself (from the socket) when nothing is in front and the request carried no such header. With more
// than one proxy in front, `AR_TRUSTED_PROXIES` names them and the walk passes over them (slice 61). A Console reached
// directly, without a proxy that writes the header, takes what the visitor sent: see OPERATION.md.

/** The visitor's address by an X-Forwarded-For value; undefined without one, or when its last entry is no address. */
export function visitorAddressFrom(
  forwardedFor: string | null,
  trusted: readonly ParsedCidr[] = [],
): string | undefined {
  return forwardedFor === null ? undefined : forwardedAddress(forwardedFor, trusted);
}

/** The visitor's address of the request being handled, or undefined when it is not known. */
export async function visitorAddress(): Promise<string | undefined> {
  return visitorAddressFrom((await headers()).get("x-forwarded-for"), trustedProxies());
}
