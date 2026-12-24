import {
  CLIENT_ADDRESS_HEADER,
  cidrContains,
  forwardedAddress,
  isTrustedProxy,
  type ParsedCidr,
  parseAddress,
  parseCidr,
} from "@antireverse/protocol";
import type { Context } from "hono";

// Slice 61: whose address a request counts for. The limits by network and the log of failed sign-ins reduce it to its
// prefix at once (prefix.ts); nothing here keeps or logs an address.

/** The client address of a request, or undefined. Reduced to its prefix by whoever uses it, at once. */
export type ClientAddress = (c: Context) => string | undefined;

export interface ClientAddresses {
  /**
   * Where the request began: the socket's peer, or, when that is a trusted proxy, the address it forwarded
   * (X-Forwarded-For, walked from its end over trusted proxies). For the public routes.
   */
  origin: ClientAddress;
  /**
   * Whom the request is for: as `origin`, but for a request of the Console the visitor that it names in
   * `X-Airverse-Client-Address`. The Console is a peer on loopback (the API listens on localhost by default) or a
   * trusted one whose request carries no X-Forwarded-For. With that header a trusted peer is a proxy, and the request
   * is somebody else's, who could have written the Console's header. For the routes that a person signs in or confirms with.
   */
  visitor: ClientAddress;
}

const LOOPBACK = ["127.0.0.0/8", "::1/128"].map((cidr) => parseCidr(cidr) as ParsedCidr);

export function createClientAddresses(deps: {
  /** The socket's peer address of a request. */
  peer: ClientAddress;
  /** `AR_TRUSTED_PROXIES`. Empty: no X-Forwarded-For is read. */
  trusted: readonly ParsedCidr[];
}): ClientAddresses {
  const { trusted } = deps;
  const read = (c: Context): { origin: string | undefined; mayBeConsole: boolean } => {
    const peer = deps.peer(c);
    if (!isTrustedProxy(trusted, peer)) {
      return { origin: peer, mayBeConsole: LOOPBACK.some((range) => cidrContains(range, peer)) };
    }
    const header = c.req.header("x-forwarded-for");
    if (header === undefined) return { origin: peer, mayBeConsole: true };
    return { origin: forwardedAddress(header, trusted) ?? peer, mayBeConsole: false };
  };
  return {
    origin: (c) => read(c).origin,
    visitor: (c) => {
      const { origin, mayBeConsole } = read(c);
      const named = mayBeConsole ? c.req.header(CLIENT_ADDRESS_HEADER)?.trim() : undefined;
      return parseAddress(named) === null ? origin : named;
    },
  };
}
