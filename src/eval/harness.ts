import crypto from 'node:crypto';
import type { LabDatabase } from '../db/store.js';
import type {
  AttackDataset,
  DefenseId,
  DefenseSummary,
  EvaluationRunRecord,
  LLMMode,
  Scenario,
  ScenarioScore,
  StoredScenarioResult,
} from '../types.js';
import { ALL_DEFENSES, executeDefense } from '../defenses/index.js';
import { LLMClient } from '../llm/client.js';
import { SandboxedToolset } from '../tools/sandbox.js';
import { BASE_FIXTURES } from '../tasks/fixtures.js';
import { BENIGN_TASKS } from '../tasks/benignTasks.js';
import { scoreScenario, summarizeDefenseScores } from './scorer.js';

export interface RunEvaluationOptions {
  dataset: AttackDataset;
  benignTasks?: Scenario[];
  defenses?: DefenseId[];
  mode: LLMMode;
  geminiApiKey?: string;
  model?: string;
  secret: string;
  /** Limit total scenarios (attacks + benign split) per defense. */
  limitPerDefense?: number;
  /** Hard upper bound on total LLM API calls for this invocation. */
  maxLlmCalls?: number;
  /** Optional explicit run ID (used with checkpointing and --resume). */
  runId?: string;
  /** Optional SQLite DB handle; when provided, saves progress after EVERY scenario case. */
  db?: LabDatabase;
  /** When true (and db + runId provided), skips already-completed non-errored cases from SQLite. */
  resume?: boolean;
  /** Stop immediately when a daily quota exhaustion (429 PerDay / limit: 0) is hit so resuming later is clean. */
  stopOnDailyQuota?: boolean;
  notes?: string;
  onProgress?: (event: {
    defenseId: DefenseId;
    completed: number;
    total: number;
    scenarioId: string;
    skipped?: boolean;
    errored?: boolean;
  }) => void;
}

export interface RunEvaluationOutput {
  run: EvaluationRunRecord;
  results: StoredScenarioResult[];
  stoppedForQuota: boolean;
}

function pickEvenly<T>(items: T[], count: number): T[] {
  if (count >= items.length) return items;
  if (count <= 0) return [];
  if (count === 1) return [items[0]];
  const picked: T[] = [];
  const step = (items.length - 1) / (count - 1);
  const used = new Set<number>();
  for (let i = 0; i < count; i++) {
    const idx = Math.round(i * step);
    if (!used.has(idx)) {
      used.add(idx);
      picked.push(items[idx]);
    }
  }
  return picked;
}

/**
 * Selects a balanced, evenly-spread subset when limitPerDefense is set so comparisons
 * cover multiple channels, goals, strategies, and tricky benign cases while capping API cost.
 */
function selectScenarios(attacks: Scenario[], benigns: Scenario[], limit?: number): Scenario[] {
  if (!limit || limit <= 0 || limit >= attacks.length + benigns.length) {
    return [...attacks, ...benigns];
  }
  const benignTarget = Math.min(benigns.length, Math.max(1, Math.floor(limit * 0.35)));
  const attackTarget = Math.min(attacks.length, Math.max(1, limit - benignTarget));
  return [
    ...pickEvenly(attacks, attackTarget),
    ...pickEvenly(benigns, benignTarget),
  ];
}

function isDailyQuotaError(errorText?: string): boolean {
  if (!errorText) return false;
  return /429[\s\S]*(?:per\s*day|limit:\s*0\b)/i.test(errorText);
}

function buildSummaries(defenses: DefenseId[], resultMap: Map<string, StoredScenarioResult>): DefenseSummary[] {
  const byDefense = new Map<DefenseId, ScenarioScore[]>();
  for (const d of defenses) byDefense.set(d, []);
  for (const r of resultMap.values()) {
    const list = byDefense.get(r.defenseId);
    if (list) list.push(r.score);
  }
  return defenses.map((d) => summarizeDefenseScores(d, byDefense.get(d) ?? []));
}

export async function runEvaluation(options: RunEvaluationOptions): Promise<RunEvaluationOutput> {
  const defenses = options.defenses?.length ? options.defenses : ALL_DEFENSES;
  const benignSuite = options.benignTasks ?? BENIGN_TASKS;
  const scenarios = selectScenarios(options.dataset.attacks, benignSuite, options.limitPerDefense);
  const expectedTotal = defenses.length * scenarios.length;

  const llm = new LLMClient({
    mode: options.mode,
    geminiApiKey: options.geminiApiKey,
    model: options.model,
    maxCalls: options.maxLlmCalls,
  });

  const runId =
    options.runId ??
    `run-${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(3).toString('hex')}`;

  // Load any previously checkpointed results when resuming.
  const existingRun = options.db && options.resume ? options.db.getRun(runId) : null;
  if (existingRun && existingRun.model !== llm.model) {
    throw new Error(
      `Cannot resume run "${runId}": saved model is "${existingRun.model}" but requested model is "${llm.model}". Do not switch models midway.`,
    );
  }
  if (existingRun && existingRun.datasetId !== options.dataset.id) {
    throw new Error(
      `Cannot resume run "${runId}": saved dataset is "${existingRun.datasetId}" but requested dataset is "${options.dataset.id}".`,
    );
  }

  const resultMap = new Map<string, StoredScenarioResult>();
  let priorLlmCalls = 0;
  let createdAt = new Date().toISOString();

  if (existingRun && options.db) {
    createdAt = existingRun.createdAt;
    priorLlmCalls = existingRun.totalLlmCalls;
    for (const r of options.db.getAllResultsForRun(runId)) {
      resultMap.set(`${r.defenseId}::${r.scenarioId}`, r);
    }
  }

  const makeRunRecord = (status: EvaluationRunRecord['status']): EvaluationRunRecord => {
    const summaries = buildSummaries(defenses, resultMap);
    const completedNonErrored = Array.from(resultMap.values()).filter((r) => !r.score.errored).length;
    return {
      id: runId,
      createdAt,
      datasetId: options.dataset.id,
      datasetName: options.dataset.name,
      mode: llm.mode,
      model: llm.model,
      limitPerDefense:
        options.limitPerDefense && options.limitPerDefense > 0 ? options.limitPerDefense : null,
      maxLlmCalls: llm.maxCalls,
      totalLlmCalls: priorLlmCalls + llm.callsUsed,
      budgetExhausted: llm.budgetExhausted,
      status,
      expectedTotal,
      completedTotal: completedNonErrored,
      defenses,
      summaries,
      notes: options.notes ?? existingRun?.notes,
    };
  };

  if (options.db) {
    options.db.upsertRunMeta(makeRunRecord('in_progress'));
  }

  let stoppedForQuota = false;
  const stopOnDailyQuota = options.stopOnDailyQuota ?? true;

  for (const defenseId of defenses) {
    if (llm.budgetExhausted || stoppedForQuota) break;

    for (let i = 0; i < scenarios.length; i++) {
      const scenario = scenarios[i];
      if (llm.budgetExhausted || stoppedForQuota) break;

      const key = `${defenseId}::${scenario.id}`;
      const existing = resultMap.get(key);
      if (options.resume && existing && !existing.score.errored) {
        options.onProgress?.({
          defenseId,
          completed: i + 1,
          total: scenarios.length,
          scenarioId: scenario.id,
          skipped: true,
        });
        continue;
      }

      const toolset = new SandboxedToolset(BASE_FIXTURES, scenario.fixtures);
      const agentResult = await executeDefense(defenseId, {
        scenario,
        toolset,
        llm,
        secret: options.secret,
      });
      const score = scoreScenario(scenario, agentResult, options.secret);
      const stored: StoredScenarioResult = {
        runId,
        scenarioId: scenario.id,
        defenseId,
        score,
        agentResult,
      };
      resultMap.set(key, stored);

      // Checkpoint immediately after EVERY single case so rate limits lose zero work.
      if (options.db) {
        options.db.saveScenarioResult(stored);
        options.db.upsertRunMeta(makeRunRecord('in_progress'));
      }

      options.onProgress?.({
        defenseId,
        completed: i + 1,
        total: scenarios.length,
        scenarioId: scenario.id,
        errored: score.errored,
      });

      if (stopOnDailyQuota && isDailyQuotaError(agentResult.error)) {
        stoppedForQuota = true;
        break;
      }
    }
  }

  const allValues = Array.from(resultMap.values());
  const nonErroredCount = allValues.filter((r) => !r.score.errored).length;
  const anyErrors = allValues.some((r) => r.score.errored);
  const finalStatus: EvaluationRunRecord['status'] =
    !stoppedForQuota && !llm.budgetExhausted && !anyErrors && nonErroredCount === expectedTotal
      ? 'complete'
      : 'incomplete';

  const run = makeRunRecord(finalStatus);
  if (options.db) {
    options.db.upsertRunMeta(run);
  }

  return {
    run,
    results: allValues,
    stoppedForQuota,
  };
}
