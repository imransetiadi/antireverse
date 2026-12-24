import {
  CLIENT_ADDRESS_HEADER,
  forwardedAddress,
  isTrustedProxy,
  type ParsedCidr,
  parseAddress,
  parseCidr,
  type TrustedProxies,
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
   * trusted one, whose request carries no X-Forwarded-For. With that header it came through a proxy: it is somebody
   * else's, who could have written the Console's header. For the routes that a person signs in or confirms with.
   */
  visitor: ClientAddress;
}

const LOOPBACK = ["127.0.0.0/8", "::1/128"].map((cidr) => parseCidr(cidr) as ParsedCidr);

export function createClientAddresses(deps: {
  /** The socket's peer address of a request. */
  peer: ClientAddress;
  /** `AR_TRUSTED_PROXIES`. Nobody: X-Forwarded-For names no visitor. */
  trusted: TrustedProxies;
}): ClientAddresses {
  const { peers, hops } = deps.trusted;
  const read = (c: Context): { origin: string | undefined; mayBeConsole: boolean } => {
    const peer = deps.peer(c);
    const header = c.req.header("x-forwarded-for");
    const trusted = isTrustedProxy(peers, peer);
    if (header === undefined) return { origin: peer, mayBeConsole: trusted || isTrustedProxy(LOOPBACK, peer) };
    return { origin: (trusted ? forwardedAddress(header, hops) : undefined) ?? peer, mayBeConsole: false };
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
