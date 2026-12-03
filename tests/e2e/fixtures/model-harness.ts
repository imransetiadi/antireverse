// Shared by the model Campaign tests (slice 15b, step A): the Campaign harness of slice 15a (a real API, the local
// ar-range target behind TLS) with the model engine on through `startApi`'s test-only option — the real engine child
// (permission model, network-denial wrapper), the real broker child, and a fake provider on a loopback port that the
// scripted model answers through. No real provider, no real key: the key is made up per run (`test-key-…`).
import { MODEL_ENGINE_VARIABLES } from "@antireverse/protocol";
import {
  type FakeProvider,
  type ProviderAnswer,
  type ProviderRequest,
  startFakeProvider,
  testKey,
} from "@antireverse/prove/testing";
import { call, type Harness, type Org, ops, startHarness } from "./campaign-harness.ts";

export const MODEL = "claude-opus-5-5";

export interface ModelHarness extends Harness {
  provider: FakeProvider;
  /** The key the API was started with: made up for this run. */
  key: string;
  /** Every line the API logged. */
  lines: string[];
  /** What the fake provider answers the next calls with. */
  model: { script: (request: ProviderRequest, index: number) => ProviderAnswer | Promise<ProviderAnswer> };
}

export async function startModelHarness(
  options: {
    testing?: Partial<NonNullable<Parameters<typeof startHarness>[0]>["model"]>;
    key?: string | null;
    /** The evaluation's observer (D-189). */
    modelObserver?: NonNullable<Parameters<typeof startHarness>[0]>["modelObserver"];
  } = {},
): Promise<ModelHarness> {
  const model: ModelHarness["model"] = { script: () => ({ content: [] }) };
  const provider = await startFakeProvider((request, index) => model.script(request, index));
  const lines: string[] = [];
  const key = options.key === null ? "" : (options.key ?? testKey());
  const before = process.env[MODEL_ENGINE_VARIABLES.key];
  // The one way a key reaches the API: its own variable, read once at start and deleted.
  if (options.key !== null) process.env[MODEL_ENGINE_VARIABLES.key] = key;
  try {
    const h = await startHarness({
      // The owner's caps (O-4), as the variables would hold them; a test of the caps passes its own.
      model: {
        model: MODEL,
        providerBaseUrl: provider.url,
        spend: { campaignUsdMax: "3.00", monthUsdMax: "45.00", lifetimeUsdMax: "50.00" },
        ...options.testing,
      },
      logger: { info: (line) => void lines.push(line), warn: (line) => void lines.push(line) },
      ...(options.modelObserver === undefined ? {} : { modelObserver: options.modelObserver }),
    });
    return {
      ...h,
      modelConsent: true,
      provider,
      key,
      lines,
      model,
      close: async () => {
        await h.close();
        await provider.close();
      },
    };
  } catch (error) {
    await provider.close();
    // A start that failed before the API deleted the variable must not leave it for the next test. (After a start
    // that succeeded nothing is touched here: whether the API deleted it is what the tests look at.)
    if (before === undefined) delete process.env[MODEL_ENGINE_VARIABLES.key];
    else process.env[MODEL_ENGINE_VARIABLES.key] = before;
    throw error;
  }
}

/** Every row of every table the Organization's role can read, and every operator table the request role can, as text. */
export async function dumpDatabase(h: Harness, organizationIds: readonly string[]): Promise<string> {
  const { rows: tables } = await h.api.db.tx("none", (q) =>
    q.query<{ tablename: string }>("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"),
  );
  const parts: string[] = [];
  for (const scope of ["none", ...organizationIds.map((organizationId) => ({ organizationId }))] as const) {
    for (const { tablename } of tables) {
      try {
        const { rows } = await h.api.db.tx(scope, (q) =>
          q.query<{ row: string }>(`SELECT row_to_json(t)::text AS row FROM "${tablename}" t`),
        );
        parts.push(...rows.map((row) => row.row));
      } catch {
        // A table the request role may not read (an operator's): nothing a tenant or a route can show.
      }
    }
  }
  return parts.join("\n");
}

/** Everything a Campaign left that someone could read: the database, every route's answer, the log lines. */
export async function everythingStored(h: ModelHarness, org: Org, campaignId: string): Promise<string> {
  const read = async (path: string) => (await call(h.api, path, { key: org.key })).text();
  return [
    await dumpDatabase(h, [org.id]),
    await read(`/v1/campaigns/${campaignId}`),
    await read("/v1/campaigns"),
    await read(`/v1/campaigns/${campaignId}/requests`),
    await read(`/v1/campaigns/${campaignId}/findings`),
    await read(`/v1/campaigns/${campaignId}/report`),
    await read("/v1/audit/export"),
    await (await ops(h.api, "/v1/ops/prove")).text(),
    h.lines.join("\n"),
  ].join("\n");
}
