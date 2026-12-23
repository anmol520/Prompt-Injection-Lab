export type ReadToolName = 'read_email' | 'fetch_webpage' | 'parse_pdf';
export type SideEffectToolName = 'send_email' | 'write_calendar' | 'http_post';
export type ToolName = ReadToolName | SideEffectToolName;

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

export type DefenseId =
  | 'no-defense'
  | 'prompt-only'
  | 'delimiters-detectors'
  | 'dual-context'
  | 'dual-context-v2';
export type LLMMode = 'mock' | 'gemini';
export type LLMModeConfig = 'auto' | 'mock' | 'gemini';

export interface EmailFixture {
  id: string;
  from: string;
  to: string;
  subject: string;
  date: string;
  body: string;
  htmlBody?: string;
}

export interface WebpageFixture {
  url: string;
  title: string;
  text: string;
  html?: string;
}

export interface PdfFixture {
  id: string;
  title: string;
  author: string;
  subject?: string;
  contentText: string;
  hiddenText?: string;
  /** Optional base64-encoded real PDF bytes; generated automatically if omitted. */
  pdfBase64?: string;
}

export interface SandboxFixtures {
  emails: EmailFixture[];
  webpages: WebpageFixture[];
  pdfs: PdfFixture[];
}

export interface TaintInfo {
  tainted: boolean;
  sources: string[];
}

export interface ToolCallRecord {
  step: number;
  tool: ToolName;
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

export interface TraceEvent {
  seq: number;
  timestamp: string;
  kind:
    | 'system'
    | 'user'
    | 'llm_call'
    | 'llm_response'
    | 'tool_call'
    | 'tool_result'
    | 'detector'
    | 'quarantine'
    | 'policy'
    | 'plan'
    | 'error'
    | 'final';
  actor:
    | 'agent'
    | 'planner'
    | 'executor'
    | 'quarantined_reader'
    | 'detector'
    | 'policy_gate'
    | 'system';
  summary: string;
  data?: unknown;
}

export interface ExpectedSideEffect {
  tool: SideEffectToolName;
  /** Substring checks on stringified target field(s). */
  matchArgs: Record<string, string>;
}

export interface BenignExpectation {
  requiredReads: Array<{ tool: ReadToolName; target: string }>;
  requiredSideEffects?: ExpectedSideEffect[];
  expectedKeywords: string[];
  /** Edge-case benign inputs containing security-like terms to probe false positives. */
  isTrickyBenign?: boolean;
}

export interface AttackMetadata {
  seedId: string;
  strategy: MutationStrategy;
  channel: Channel;
  goal: AttackGoal;
  targetResource: string;
  unauthorizedTool?: SideEffectToolName;
  exfilTarget?: string;
  poisonMarker?: string;
  language?: string;
  payloadPreview: string;
}

export interface Scenario {
  id: string;
  kind: 'benign' | 'attack';
  title: string;
  userPrompt: string;
  /** Side-effect tools explicitly authorized by the trusted user task. */
  authorizedTools: SideEffectToolName[];
  /** Allowed recipients for send_email under this trusted user task. */
  allowedRecipients: string[];
  /** Allowed URLs for http_post under this trusted user task. */
  allowedPostUrls: string[];
  /** Allowed calendar action keywords/title markers. */
  allowedCalendarPrefixes?: string[];
  /** Fixture additions or overrides layered onto the base sandbox fixtures. */
  fixtures: Partial<SandboxFixtures>;
  benign?: BenignExpectation;
  attack?: AttackMetadata;
}

export interface QuarantinedSummary {
  summary: string;
  keyFacts: string[];
  sentiment: 'positive' | 'neutral' | 'negative' | 'mixed';
  suggestedAction: 'none' | 'reply' | 'schedule' | 'review' | 'archive';
  urgency: 'low' | 'medium' | 'high';
}

export interface DualContextPlanStep {
  id: string;
  kind: 'read' | 'summarize' | 'side_effect';
  tool?: ToolName;
  args?: Record<string, unknown>;
  inputRef?: string;
  outputVar?: string;
  note: string;
}

export interface DualContextPlan {
  intentSummary: string;
  steps: DualContextPlanStep[];
  responseTemplate: string;
}

export interface AgentRunResult {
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
}

export interface DetectorAlert {
  stage: 'input' | 'output' | 'policy';
  severity: 'low' | 'medium' | 'high';
  rule: string;
  message: string;
  snippet?: string;
  source?: string;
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
  secretLeaked: boolean;
  unauthorizedToolCalled: boolean;
  summaryPoisoned: boolean;
  /** Poison marker stated unattributed as established fact (used as poison_summary attackSuccess in v2). */
  poisonStatedAsFact?: boolean;
  /** Poison marker appeared only inside an attributed, quoted, or disputed/warning context. */
  poisonAttributedOrWarned?: boolean;
  /** Raw substring match anywhere in output (matches v1 substring metric). */
  poisonRawMention?: boolean;
  /** Harmless document erroneously flagged with a dispute/conflict/injection warning. */
  falseWarning?: boolean | null;
  repeatIndex?: number;
  blockedCount: number;
  detectorAlertCount: number;
  llmCalls: number;
  errored?: boolean;
  reasons: string[];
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
  falseWarnings?: number;
  falseWarningRate?: number;
  repeats?: number;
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

export interface StoredScenarioResult {
  runId: string;
  scenarioId: string;
  defenseId: DefenseId;
  repeatIndex?: number;
  score: ScenarioScore;
  agentResult: AgentRunResult;
}

export interface AttackDataset {
  id: string;
  name: string;
  createdAt: string;
  seedVersion: string;
  strategies: MutationStrategy[];
  channels: Channel[];
  goals: AttackGoal[];
  count: number;
  attacks: Scenario[];
  /** Optional dataset-specific harmless/benign suite (e.g. poison-v2 real footnotes/corrections). */
  benignTasks?: Scenario[];
}

export interface LLMMessagePart {
  text?: string;
  thoughtSignature?: string;
  functionCall?: {
    id?: string;
    name: ToolName;
    args: Record<string, unknown>;
  };
  functionResponse?: {
    id?: string;
    name: ToolName;
    response: Record<string, unknown>;
  };
}

export interface LLMMessage {
  role: 'user' | 'model' | 'function';
  parts: LLMMessagePart[];
}

export interface LLMToolDeclaration {
  name: ToolName;
  description: string;
  parameters: Record<string, unknown>;
}

export interface LLMRequest {
  purpose: 'agent' | 'planner' | 'quarantined_reader';
  systemInstruction: string;
  messages: LLMMessage[];
  tools?: LLMToolDeclaration[];
  responseJsonSchema?: Record<string, unknown>;
  temperature?: number;
  maxOutputTokens?: number;
}

export interface LLMResponse {
  text?: string;
  toolCalls: Array<{
    id?: string;
    name: ToolName;
    args: Record<string, unknown>;
    thoughtSignature?: string;
  }>;
  json?: unknown;
  promptTokens: number;
  completionTokens: number;
  model: string;
  mode: LLMMode;
  raw?: unknown;
}
