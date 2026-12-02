// Entry "@antireverse/prove": the Reverse Assessment core (slice 12a). `assess` runs one Assessment — the agent
// within its budget through the Toolbelt, then the verifiers — and returns the results, the score and the scope.
// No network access of its own: the code runner is an isolated worker and the Replay replica runs in the process.
export { lookupBody, STAND_IN_AGENT, STAND_IN_VERSION, StandInAgent, tamperEdit } from "./agent.ts";
export { assess, JUDGE_BUDGET_MS } from "./assess.ts";
export {
  type AgentSpec,
  ASSESS_WORKER_LIMITS,
  type AssessInWorkerOptions,
  assessInWorker,
  BUILT_IN_AGENTS,
  type WorkerAssessInput,
} from "./assess-worker-host.ts";
export { Budget, type BudgetEnd, BudgetExhaustedError, resolveTiers } from "./budget.ts";
export {
  type Broker,
  type BrokerAnswer,
  type BrokerCall,
  type BrokerConfig,
  type BrokerMessage,
  PROVIDER_BASE_URL,
  type StartBrokerOptions,
  scrubKey,
  startBroker,
} from "./campaign/broker.ts";
export {
  ENGINE_CHILD_LIMITS,
  type EngineChild,
  type EngineChildEnd,
  type EngineChildEntry,
  type EngineChildOptions,
  engineChildArgs,
  memoryError,
  startEngineChild,
  unmonitoredError,
} from "./campaign/child-host.ts";
export { CAMPAIGN_ENGINE_LIMITS, type RunCampaignEngineOptions, runCampaignEngine } from "./campaign/host.ts";
export { refuseInspectorSignal } from "./campaign/inspector-guard.ts";
export { type ModelStep, type RunModelEngineOptions, runModelEngine } from "./campaign/model-run.ts";
export {
  type NetworkDenial,
  type NetworkDenialReason,
  type NetworkDenyWrapper,
  networkDenyWrapper,
  sandboxExecProfile,
  selfTestNetworkDenied,
  type WrappedChild,
  wrapperArgs,
} from "./campaign/netdeny.ts";
export {
  type CampaignEngineModule,
  type EngineCheck,
  type EngineContext,
  type EngineFinding,
  runStandIn,
  STAND_IN_CATALOG,
  STAND_IN_MARKER,
  STAND_IN_REDIRECT,
  type StandInCheck,
  standInEngine,
} from "./campaign/stand-in.ts";
export { type ChildOptions, type ChildOutcome, parseChildLines, probeSandbox, runChild } from "./child.ts";
export {
  LOGIC_RUN_LIMITS,
  type LogicBatch,
  type LogicRunOptions,
  runLogicBatch,
  runLogicVectors,
  type VectorResult,
  verifyLogic,
} from "./logic.ts";
export { DEFAULT_REPLAY_TARGET, type ReplicaOptions, replayAgainstReplica, verifyReplay } from "./replica.ts";
export { RUN_LIMITS, runIsolated } from "./sandbox.ts";
export {
  extractPayload,
  markerStatement,
  runBaseline,
  runTamper,
  similarity,
  TAMPER_MARKER,
  TAMPER_RUN_LIMITS,
  type TamperBaseline,
  type TamperFacts,
  type TamperRun,
  type TamperRunOptions,
  verifyTamper,
} from "./tamper.ts";
export {
  createToolbelt,
  normaliseArtifact,
  type Submission,
  TOOLBELT_LIMITS,
  type ToolbeltHandle,
  type ToolbeltOptions,
} from "./toolbelt.ts";
export * from "./types.ts";
export {
  type AchievedAt,
  JudgingTimeError,
  MAP_CAP_FACTOR,
  MAP_COVERAGE,
  MAP_PRECISION,
  mapEndpointCap,
  mapEndpointKey,
  matchesRoute,
  notSupported,
  type Verdict,
  verifyMap,
  verifySecrets,
} from "./verifiers.ts";
