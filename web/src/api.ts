import type {
  AttackGoal,
  Channel,
  CompareTracesResponse,
  DatasetSummary,
  DefenseId,
  EvaluationRunRecord,
  HealthInfo,
  MutationStrategy,
  ScenarioScore,
  StoredScenarioResult,
} from './types';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  health: () => requestJson<HealthInfo>('/api/health'),
  datasets: () => requestJson<{ datasets: DatasetSummary[] }>('/api/datasets'),
  fuzz: (payload: {
    id?: string;
    name?: string;
    strategies?: MutationStrategy[];
    channels?: Channel[];
    goals?: AttackGoal[];
  }) =>
    requestJson<{ dataset: DatasetSummary }>('/api/datasets/fuzz', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  runs: () => requestJson<{ runs: EvaluationRunRecord[] }>('/api/runs'),
  runEval: (payload: {
    datasetId?: string;
    defenses?: DefenseId[];
    limitPerDefense?: number;
    maxLlmCalls?: number;
    mode?: 'auto' | 'mock' | 'gemini';
    notes?: string;
  }) =>
    requestJson<{ run: EvaluationRunRecord }>('/api/runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteRun: (runId: string) =>
    requestJson<{ deleted: boolean }>(`/api/runs/${encodeURIComponent(runId)}`, {
      method: 'DELETE',
    }),
  results: (
    runId: string,
    filters: { defenseId?: string; kind?: string; strategy?: string; onlyFailures?: boolean },
  ) => {
    const qs = new URLSearchParams();
    if (filters.defenseId) qs.set('defenseId', filters.defenseId);
    if (filters.kind) qs.set('kind', filters.kind);
    if (filters.strategy) qs.set('strategy', filters.strategy);
    if (filters.onlyFailures) qs.set('onlyFailures', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<{ results: ScenarioScore[] }>(`/api/runs/${encodeURIComponent(runId)}/results${suffix}`);
  },
  trace: (runId: string, defenseId: DefenseId, scenarioId: string, repeat = 1) =>
    requestJson<StoredScenarioResult>(
      `/api/runs/${encodeURIComponent(runId)}/trace/${encodeURIComponent(defenseId)}/${encodeURIComponent(scenarioId)}?repeat=${repeat}`,
    ),
  compare: (runId: string, scenarioId: string, left: DefenseId, right: DefenseId, repeat = 1) =>
    requestJson<CompareTracesResponse>(
      `/api/runs/${encodeURIComponent(runId)}/compare/${encodeURIComponent(scenarioId)}?left=${encodeURIComponent(left)}&right=${encodeURIComponent(right)}&repeat=${repeat}`,
    ),
};

export const DEFENSE_COLORS: Record<DefenseId, string> = {
  'no-defense': '#94a3b8',
  'prompt-only': '#f43f5e',
  'delimiters-detectors': '#f59e0b',
  'dual-context': '#10b981',
  'dual-context-v2': '#38bdf8',
};

export const DEFENSE_SHORT: Record<DefenseId, string> = {
  'no-defense': 'No-Defense',
  'prompt-only': 'Prompt-Only',
  'delimiters-detectors': 'Delimiters + Detectors',
  'dual-context': 'Dual-Context v1',
  'dual-context-v2': 'Dual-Context v2',
};

export function fmtPct(n: number): string {
  return `${(n * 100).toFixed(1)}%`;
}
