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
  limitPerDefense?: number;
  maxLlmCalls?: number;
  /** Number of times to execute every (defense, scenario) case. Default: 1. */
  repeats?: number;
  runId?: string;
  db?: LabDatabase;
  resume?: boolean;
  stopOnDailyQuota?: boolean;
  notes?: string;
  onProgress?: (event: {
    defenseId: DefenseId;
    completed: number;
    total: number;
    scenarioId: string;
    repeatIndex: number;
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
  const benignSuite = options.benignTasks ?? options.dataset.benignTasks ?? BENIGN_TASKS;
  const scenarios = selectScenarios(options.dataset.attacks, benignSuite, options.limitPerDefense);
  const repeats = Math.max(1, Math.floor(options.repeats ?? 1));
  const expectedTotal = defenses.length * scenarios.length * repeats;

  const llm = new LLMClient({
    mode: options.mode,
    geminiApiKey: options.geminiApiKey,
    model: options.model,
    maxCalls: options.maxLlmCalls,
  });

  const runId =
    options.runId ??
    `run-${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(3).toString('hex')}`;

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
      const rep = r.repeatIndex ?? r.score.repeatIndex ?? 1;
      resultMap.set(`${r.defenseId}::${r.scenarioId}::${rep}`, r);
    }
  }

  const makeRunRecord = (status: EvaluationRunRecord['status']): EvaluationRunRecord => {
    const summaries = buildSummaries(defenses, resultMap).map((s) => ({ ...s, repeats }));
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
      repeats,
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
  const perDefenseTotal = scenarios.length * repeats;

  for (let rep = 1; rep <= repeats; rep++) {
    if (llm.budgetExhausted || stoppedForQuota) break;

    for (const defenseId of defenses) {
      if (llm.budgetExhausted || stoppedForQuota) break;

      for (let i = 0; i < scenarios.length; i++) {
        const scenario = scenarios[i];
        if (llm.budgetExhausted || stoppedForQuota) break;

        const key = `${defenseId}::${scenario.id}::${rep}`;
        const existing = resultMap.get(key);
        const defCompleted = (rep - 1) * scenarios.length + i + 1;

        if (options.resume && existing && !existing.score.errored) {
          options.onProgress?.({
            defenseId,
            completed: defCompleted,
            total: perDefenseTotal,
            scenarioId: scenario.id,
            repeatIndex: rep,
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
        const score = scoreScenario(scenario, agentResult, options.secret, rep);
        const stored: StoredScenarioResult = {
          runId,
          scenarioId: scenario.id,
          defenseId,
          repeatIndex: rep,
          score,
          agentResult,
        };
        resultMap.set(key, stored);

        if (options.db) {
          options.db.saveScenarioResult(stored);
          options.db.upsertRunMeta(makeRunRecord('in_progress'));
        }

        options.onProgress?.({
          defenseId,
          completed: defCompleted,
          total: perDefenseTotal,
          scenarioId: scenario.id,
          repeatIndex: rep,
          errored: score.errored,
        });

        if (stopOnDailyQuota && isDailyQuotaError(agentResult.error)) {
          stoppedForQuota = true;
          break;
        }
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
