// Run before every test file of every project (vitest.config.ts, `setupFiles`): the variables a model provider's
// tools read are removed from the test worker's environment. A developer's or an agent's shell may hold a real key
// and base URL for other tools; they are not this project's, and no test may use them or reach a real provider by
// accident. A test that needs one of these names sets a made-up value itself. Values are never read here.
// (Slice 15b. The second guard is in packages/prove: a broker without a loopback provider does not start in a test run.)

export const PROVIDER_VARIABLES: readonly string[] = [
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "ANTHROPIC_BASE_URL",
  "ANTHROPIC_PROFILE",
  "ANTHROPIC_WEBHOOK_SIGNING_KEY",
  "ANTHROPIC_FEDERATION_RULE_ID",
  "ANTHROPIC_ORGANIZATION_ID",
  "ANTHROPIC_IDENTITY_TOKEN",
  "ANTHROPIC_IDENTITY_TOKEN_FILE",
  "ANTHROPIC_SERVICE_ACCOUNT_ID",
  "ANTHROPIC_WORKSPACE_ID",
  "AR_PROVE_MODEL_KEY",
  "AR_PROVE_ENGINE",
  "AR_PROVE_MODEL",
];

for (const name of PROVIDER_VARIABLES) delete process.env[name];
