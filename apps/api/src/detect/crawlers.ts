// Written by `npx tsx apps/api/scripts/crawlers.ts`: do not edit. The networks that lie wholly within the published
// ranges of search crawlers:
// - https://developers.google.com/static/crawling/ipranges/common-crawlers.json (2026-12-22)
// - https://www.bing.com/toolbox/bingbot.json (2024-01-03)

export const CRAWLER_NETWORKS: ReadonlySet<string> = new Set([
  "13.66.139.0/24",
  "13.66.144.0/24",
  "40.77.167.0/24",
  "40.77.177.0/24",
  "40.77.178.0/24",
  "40.77.179.0/24",
  "40.77.188.0/24",
  "40.77.189.0/24",
  "40.77.190.0/24",
  "40.77.191.0/24",
  "40.77.202.0/24",
  "52.167.144.0/24",
  "65.55.210.0/24",
  "66.249.64.0/24",
  "66.249.65.0/24",
  "66.249.66.0/24",
  "66.249.68.0/24",
  "66.249.69.0/24",
  "66.249.70.0/24",
  "66.249.71.0/24",
  "66.249.72.0/24",
  "66.249.73.0/24",
  "66.249.74.0/24",
  "66.249.75.0/24",
  "66.249.76.0/24",
  "66.249.77.0/24",
  "66.249.78.0/24",
  "157.55.39.0/24",
  "192.178.4.0/24",
  "192.178.6.0/24",
  "192.178.7.0/24",
  "199.30.24.0/24",
  "199.30.25.0/24",
  "207.46.13.0/24",
  "2001:4860:4801::/48",
]);

/** Whether the network of an Event is a search crawler's. The network is that of the connection, not of a header. */
export const isCrawlerNetwork = (ipPrefix: string): boolean => CRAWLER_NETWORKS.has(ipPrefix);
