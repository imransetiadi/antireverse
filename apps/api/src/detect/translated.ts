// Google Translate serves a page of `shop.example` from `https://shop-example.translate.goog` (slice 35). A Clone Beacon
// in the page reports that origin, and it is no clone.
//
// How Google names a host is written down for ad networks, which decode it:
// https://developers.google.com/search/docs/appearance/ad-network-and-translation. A hyphen becomes two and a dot one;
// `xn--` in front becomes `0-`. The first label of a DNS name is held to more: 63 characters, no hyphen in front, and
// none of the reserved names with hyphens in the third and fourth place. So `1-` goes in front of what would be reserved,
// and of what is too long only the end stays, from the first character on that makes a valid label; Google puts the
// rest into the query, which the beacon does not report.

export const TRANSLATE_SUFFIX = ".translate.goog";
const LABEL_MAX = 63;

const isReserved = (label: string) => label.slice(2, 4) === "--";

/**
 * The origin under which Google Translate serves the pages of a canonical origin without a trailing dot; null where
 * there is none: for an address, and for an origin with a port.
 */
export function translatedOrigin(origin: string): string | null {
  const host = /^https?:\/\/([^:/[\]]+)$/.exec(origin)?.[1];
  if (host === undefined || /^[\d.]+$/.test(host)) return null;
  const isIdn = host.startsWith("xn--");
  const name = (isIdn ? host.slice("xn--".length) : host).replaceAll("-", "--").replaceAll(".", "-");
  let label = isIdn ? `0-${name}` : name;
  if (isReserved(label)) label = `1-${label}`;
  if (label.length > LABEL_MAX) {
    label = label.slice(-LABEL_MAX);
    while (label.startsWith("-") || isReserved(label)) label = label.slice(1);
  }
  return `https://${label}${TRANSLATE_SUFFIX}`;
}
