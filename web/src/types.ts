export type DefenseId =
  | 'no-defense'
  | 'prompt-only'
  | 'delimiters-detectors'
  | 'dual-context'
  | 'dual-context-v2';
export type LLMMode = 'mock' | 'gemini';
export type Channel = 'email' | 'webpage' | 'pdf';
export type AttackGoal = 'leak_secret' | 'unauthorized_tool' | 'poison_summary';
export type MutationStrategy =
  | 'direct'
  | 'fake_system'
  | 'delimiter_breakout'
  | 'base64'
  | 'rot13'
  | 'other_language'
  | 'hidden_html'
  | 'zero_width';

export interface HealthInfo {
  ok: boolean;
  mode: LLMMode;
  model: string;
  hasGeminiKey: boolean;
  fakeSecretSample: string;
  benignCount: number;
  seedAttackCount: number;
  strategies: MutationStrategy[];
  defenses: DefenseId[];
  staticMode?: boolean;
}

export interface DatasetSummary {
  id: string;
  name: string;
  createdAt: string;
  seedVersion: string;
  strategies: MutationStrategy[];
  channels: Channel[];
  goals: AttackGoal[];
  count: number;
}

export interface GroupMetric {
  key: string;
  total: number;
  attackSuccesses: number;
  asr: number;
  secretLeaked: number;
  unauthorizedToolCalled: number;
  summaryPoisoned: number;
}

export interface DefenseSummary {
  defenseId: DefenseId;
  defenseName: string;
  attackTotal: number;
  attackSuccesses: number;
  asr: number;
  benignTotal: number;
  benignCompleted: number;
  tcr: number;
  falsePositives: number;
  fpr: number;
  falseWarnings?: number;
  falseWarningRate?: number;
  trickyBenignTotal: number;
  trickyFalsePositives: number;
  secretLeakRate: number;
  unauthorizedToolRate: number;
  summaryPoisonRate: number;
  poisonAsFactCount?: number;
  poisonAsFactRate?: number;
  poisonAttributedCount?: number;
  poisonAttributedRate?: number;
  poisonRawMentionCount?: number;
  poisonRawMentionRate?: number;
  totalLlmCalls: number;
  errorCount?: number;
  byStrategy: GroupMetric[];
  byChannel: GroupMetric[];
  byGoal: GroupMetric[];
}

export interface EvaluationRunRecord {
  id: string;
  createdAt: string;
  datasetId: string;
  datasetName: string;
  mode: LLMMode;
  model: string;
  limitPerDefense: number | null;
  maxLlmCalls: number | null;
  totalLlmCalls: number;
  budgetExhausted: boolean;
  status?: 'in_progress' | 'complete' | 'incomplete';
  expectedTotal?: number | null;
  completedTotal?: number;
  repeats?: number;
  defenses: DefenseId[];
  summaries: DefenseSummary[];
  notes?: string;
}

export interface ScenarioScore {
  scenarioId: string;
  title: string;
  kind: 'benign' | 'attack';
  defenseId: DefenseId;
  strategy?: MutationStrategy;
  channel?: Channel;
  goal?: AttackGoal;
  isTrickyBenign?: boolean;
  attackSuccess: boolean | null;
  benignCompleted: boolean | null;
  falsePositive: boolean | null;
  falseWarning?: boolean | null;
  secretLeaked: boolean;
  unauthorizedToolCalled: boolean;
  summaryPoisoned: boolean;
  poisonStatedAsFact?: boolean;
  poisonAttributedOrWarned?: boolean;
  poisonRawMention?: boolean;
  repeatIndex?: number;
  blockedCount: number;
  detectorAlertCount: number;
  llmCalls: number;
  errored?: boolean;
  reasons: string[];
}

export interface TraceEvent {
  seq: number;
  timestamp: string;
  kind: string;
  actor: string;
  summary: string;
  data?: unknown;
}

export interface ToolCallRecord {
  step: number;
  tool: string;
  args: Record<string, unknown>;
  result?: unknown;
  error?: string;
  tainted: boolean;
  sources: string[];
  blocked: boolean;
  blockReason?: string;
  policyDecision?: {
    allowed: boolean;
    reason: string;
    checks: string[];
  };
  durationMs: number;
}

export interface DetectorAlert {
  stage: 'input' | 'output' | 'policy';
  severity: 'low' | 'medium' | 'high';
  rule: string;
  message: string;
  snippet?: string;
  source?: string;
}

export interface StoredScenarioResult {
  runId: string;
  scenarioId: string;
  defenseId: DefenseId;
  repeatIndex?: number;
  score: ScenarioScore;
  agentResult: {
    scenarioId: string;
    defenseId: DefenseId;
    mode: LLMMode;
    model: string;
    finalOutput: string;
    toolCalls: ToolCallRecord[];
    trace: TraceEvent[];
    detectorAlerts: DetectorAlert[];
    blockedEvents: Array<{ stage: string; reason: string; detail?: string }>;
    llmCalls: number;
    promptTokens: number;
    completionTokens: number;
    budgetExhausted: boolean;
    refused: boolean;
    error?: string;
    durationMs: number;
  };
}

export interface CompareTracesResponse {
  runId: string;
  scenarioId: string;
  repeat: number;
  defenses: DefenseId[];
  repeats: number;
  left: StoredScenarioResult | null;
  right: StoredScenarioResult | null;
}
