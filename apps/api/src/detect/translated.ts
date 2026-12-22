// Google Translate serves a page of `shop.example` from `https://shop-example.translate.goog` (slice 35). A Clone Beacon
// in the page reports that origin, and it is no clone.
//
// Which host such a page has is written down for ad networks, and this follows it step by step:
// https://developers.google.com/search/docs/appearance/ad-network-and-translation. In a host a hyphen becomes two and a
// dot one; an internationalised name begins with `0-` in place of `xn--`; `1-` goes in front of a name that DNS would
// refuse. The front part of a name that is too long for DNS is the parameter `_x_tr_hp`, and `_x_tr_enc` lists the
// prefixes that are not part of the host. Google takes both from any link: `brand-com.translate.goog` with the front part
// `evil` is a page of evilbrand.com. So a report that does not say what they were is not taken for an allowed page.

const TRANSLATED = /^https:\/\/([^.:/]+)\.translate\.goog$/;

/**
 * Whether a page on `origin` whose report says `google` (`g` of `BeaconReportSchema`) is a page of the origin `allowed`
 * that Google Translate shows. Both origins are canonical, without a trailing dot. Never for an allowed origin with a
 * port: the port is a parameter that the beacon does not report.
 */
export function isTranslationOf(allowed: string, origin: string, google: string | undefined): boolean {
  const label = TRANSLATED.exec(origin)?.[1];
  const host = /^https?:\/\/([^:/[\]]+)$/.exec(allowed)?.[1];
  const [, front, encodings] = /^([^,]*),(|0|1|0,1)$/.exec(google ?? "") ?? [];
  if (label === undefined || host === undefined || front === undefined || encodings === undefined) return false;
  let name = front + label;
  if (encodings.includes("1") && name.startsWith("1-")) name = name.slice(2);
  const isIdn = encodings.includes("0") && name.startsWith("0-");
  if (!isIdn) return name === encoded(host);
  return host.startsWith("xn--") && name.slice(2) === encoded(host.slice("xn--".length));
}

const encoded = (host: string) => host.replaceAll("-", "--").replaceAll(".", "-");
