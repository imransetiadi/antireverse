import { cidrContains, type ParsedAddress, type ParsedCidr, parseAddress, parseCidr } from "./containment.ts";

// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
// Slice 61: whose word about a client's address is believed. Behind a reverse proxy every request comes from the
// proxy, which writes the client's address at the end of X-Forwarded-For; what stands before it may be the client's own
// invention. `AR_TRUSTED_PROXIES` names the machines whose entry counts, on the API and on the Console.

/** The networks of a machine as `os.networkInterfaces()` gives them. */
export type NetworkInterfaces = Record<string, readonly { cidr: string | null }[] | undefined>;

/** The word for the private networks that the machine is directly attached to, and loopback. */
const ATTACHED = "attached";
/** The word for trusting nobody, for a package that sets something else when the setting is empty. */
const NONE = "none";
const SHOWN_MAX = 60;

/** Loopback and private use: RFC 1918. IPv6 unique local addresses (fc00::/7) are wider than a `ParsedCidr` may be. */
const PRIVATE_V4 = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map(
  (cidr) => parseCidr(cidr) as ParsedCidr,
);

function isPrivate(range: ParsedCidr): boolean {
  if (range.version === 4) return PRIVATE_V4.some((wide) => range.prefix >= wide.prefix && cidrContains(wide, range));
  return range.cidr === "::1/128" || ((range.words[0] as number) & 0xfe00) === 0xfc00;
}

/** The network of the first `prefix` bits of an address; null when that is no network a `ParsedCidr` may be. */
function networkOf({ version, words }: ParsedAddress, prefix: number): ParsedCidr | null {
  const kept = words.map((word, i) => word & ~(0xffff >> Math.min(16, Math.max(0, prefix - 16 * i))) & 0xffff);
  const [high, low] = kept as [number, number];
  const text =
    version === 4
      ? `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`
      : kept.map((word) => word.toString(16)).join(":");
  return parseCidr(`${text}/${prefix}`);
}

/** An address, or a network in any spelling `parseCidr` reads; a lone address is the network of itself. */
function named(text: string): ParsedCidr | null {
  const address = parseAddress(text);
  return address === null ? parseCidr(text) : networkOf(address, address.version === 4 ? 32 : 128);
}

function attachedNetworks(interfaces: NetworkInterfaces): ParsedCidr[] {
  const found: ParsedCidr[] = [];
  for (const addresses of Object.values(interfaces)) {
    for (const { cidr } of addresses ?? []) {
      const [text, prefix] = (cidr ?? "").split("/");
      const address = parseAddress(text);
      const network = address === null ? null : networkOf(address, Number(prefix));
      if (network !== null && isPrivate(network)) found.push(network);
    }
  }
  return found;
}

/** Whose word about a client's address is believed. */
export interface TrustedProxies {
  /** A request from one of these may be forwarded for somebody else. */
  peers: readonly ParsedCidr[];
  /**
   * The entries of X-Forwarded-For that are proxies themselves: only networks that the operator named, never those of
   * the word `attached`. A proxy in a container sees some visitors as the network's gateway (IPv6 visitors of an IPv4
   * network, rootless Docker) and writes that address down; what stands before it the visitor wrote.
   */
  hops: readonly ParsedCidr[];
}

/**
 * Reads `AR_TRUSTED_PROXIES`: addresses, networks and the word `attached`, with commas or spaces between them. Unset,
 * empty or `none`: nobody. Networks are as wide as `CIDR_PREFIX_BOUNDS` allows, so "everybody" cannot be written.
 * Throws an error that names the setting and the part it could not read.
 */
export function parseTrustedProxies(text: string | undefined, interfaces: NetworkInterfaces): TrustedProxies {
  const parts = (text ?? "").split(/[\s,]+/).filter((part) => part !== "");
  if (parts.length === 1 && parts[0] === NONE) return { peers: [], hops: [] };
  const peers = new Map<string, ParsedCidr>();
  const hops = new Map<string, ParsedCidr>();
  for (const part of parts) {
    if (part === ATTACHED) {
      for (const range of attachedNetworks(interfaces)) peers.set(range.cidr, range);
      continue;
    }
    const range = named(part);
    if (range === null) {
      const shown = JSON.stringify(part.length > SHOWN_MAX ? `${part.slice(0, SHOWN_MAX)}…` : part);
      throw new Error(
        `AR_TRUSTED_PROXIES: ${shown} is not an address, a network (host bits zero; IPv4 /8 to /32, IPv6 /16 to /128) or the word "${ATTACHED}". "${NONE}" stands alone.`,
      );
    }
    peers.set(range.cidr, range);
    hops.set(range.cidr, range);
  }
  return { peers: [...peers.values()], hops: [...hops.values()] };
}

/** Whether the address is one of the trusted machines. False for what is no address. */
export function isTrustedProxy(trusted: readonly ParsedCidr[], address: string | null | undefined): boolean {
  if (trusted.length === 0) return false;
  const parsed = parseAddress(address);
  return parsed !== null && trusted.some((range) => cidrContains(range, parsed));
}

/** The address of one entry: without its port, and without the brackets of an IPv6 address, which some proxies write. */
function entryAddress(entry: string): string | null {
  const text = entry.trim();
  const address = /^\[([^\]]+)\](?::[0-9]{1,5})?$/.exec(text)?.[1] ?? /^([0-9.]+):[0-9]{1,5}$/.exec(text)?.[1] ?? text;
  return parseAddress(address) === null ? null : address;
}

/**
 * Where a request began, by an X-Forwarded-For whose writer is believed: from its end, the first entry that is not
 * one of the proxies in `hops`; with such entries only, the first of the header. An entry that is no address ends the walk
 * at the one before it (nearer the end); undefined when that is none.
 */
export function forwardedAddress(header: string, hops: readonly ParsedCidr[]): string | undefined {
  let believed: string | undefined;
  for (let end = header.length; end !== -1; ) {
    const comma = end === 0 ? -1 : header.lastIndexOf(",", end - 1);
    const address = entryAddress(header.slice(comma + 1, end));
    if (address === null) return believed;
    believed = address;
    if (!isTrustedProxy(hops, address)) return believed;
    end = comma;
  }
  return believed;
}
