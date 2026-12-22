// Renews `src/detect/crawlers.ts` (slice 37): the networks of the search crawlers that Google and Microsoft publish.
//
//   npx tsx apps/api/scripts/crawlers.ts
//
// An Event names a network, a /24 or a /48, and never an address. So a network counts only when the published ranges
// cover all of it: in a network that they cover in part, somebody else can rent the address next to the crawler's.
// One /48 is taken although its published parts are 147 of 65,536: `GOOGLE_48`.
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const SOURCES = [
  "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
  "https://www.bing.com/toolbox/bingbot.json",
];
/** All of Google's IPv6 crawler ranges lie in it, and it is in the block of Google's own network, not of its cloud. */
const GOOGLE_48 = "2001:4860:4801::/48";

interface Published {
  creationTime: string;
  prefixes: { ipv4Prefix?: string; ipv6Prefix?: string }[];
}

const covered = new Map<string, Set<number>>();
const dates: string[] = [];
let google48 = false;
for (const url of SOURCES) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  const { creationTime, prefixes } = (await response.json()) as Published;
  dates.push(`${url} (${creationTime.slice(0, 10)})`);
  for (const { ipv4Prefix, ipv6Prefix } of prefixes) {
    if (ipv6Prefix?.startsWith("2001:4860:4801:") === true) google48 = true;
    const match = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(ipv4Prefix ?? "");
    if (match === null) continue;
    const [a = 0, b = 0, c = 0, d = 0, length = 32] = match.slice(1).map(Number);
    // A published range larger than /16 is no crawler's: something is wrong with the file.
    if (length < 16) throw new Error(`${url}: ${ipv4Prefix}`);
    const first = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
    for (let address = first; address < first + 2 ** (32 - length); address++) {
      const network = `${address >>> 24}.${(address >>> 16) & 255}.${(address >>> 8) & 255}.0/24`;
      const hosts = covered.get(network) ?? new Set();
      hosts.add(address & 255);
      covered.set(network, hosts);
    }
  }
}
const whole = [...covered].filter(([, hosts]) => hosts.size === 256).map(([network]) => network);
if (whole.length < 10) throw new Error(`Only ${whole.length} whole networks: the files changed their form.`);
const order = new Intl.Collator("en", { numeric: true }).compare;
const networks = [...whole.sort(order), ...(google48 ? [GOOGLE_48] : [])];

writeFileSync(
  fileURLToPath(new URL("../src/detect/crawlers.ts", import.meta.url)),
  `// Written by \`npx tsx apps/api/scripts/crawlers.ts\`: do not edit. The networks that lie wholly within the published
// ranges of search crawlers:
${dates.map((date) => `// - ${date}`).join("\n")}

export const CRAWLER_NETWORKS: ReadonlySet<string> = new Set([
${networks.map((network) => `  "${network}",`).join("\n")}
]);

/** Whether the network of an Event is a search crawler's. The network is that of the connection, not of a header. */
export const isCrawlerNetwork = (ipPrefix: string): boolean => CRAWLER_NETWORKS.has(ipPrefix);
`,
);
console.log(`${networks.length} networks`);
