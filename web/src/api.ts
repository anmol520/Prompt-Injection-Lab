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

const IS_STATIC = import.meta.env.VITE_STATIC_MODE === 'true';
const BASE_URL = import.meta.env.BASE_URL.endsWith('/')
  ? import.meta.env.BASE_URL
  : `${import.meta.env.BASE_URL}/`;

function safeKey(value: string): string {
  return value.replace(/[^a-zA-Z0-9._-]/g, '_');
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

const staticScoresCache = new Map<string, ScenarioScore[]>();
const staticRunsCache: { runs?: EvaluationRunRecord[] } = {};

async function loadStaticRuns(): Promise<EvaluationRunRecord[]> {
  if (!staticRunsCache.runs) {
    const data = await requestJson<{ runs: EvaluationRunRecord[] }>(`${BASE_URL}static-data/runs.json`);
    staticRunsCache.runs = data.runs;
  }
  return staticRunsCache.runs;
}

async function loadStaticScores(runId: string): Promise<ScenarioScore[]> {
  const cached = staticScoresCache.get(runId);
  if (cached) return cached;
  const data = await requestJson<{ results: ScenarioScore[] }>(
    `${BASE_URL}static-data/runs/${safeKey(runId)}.scores.json`,
  );
  staticScoresCache.set(runId, data.results);
  return data.results;
}

async function loadStaticTrace(
  runId: string,
  defenseId: DefenseId,
  scenarioId: string,
  repeat = 1,
): Promise<StoredScenarioResult | null> {
  const url = `${BASE_URL}static-data/traces/${safeKey(runId)}/${safeKey(defenseId)}__${safeKey(scenarioId)}__r${repeat}.json`;
  const res = await fetch(url);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Trace load failed (${res.status})`);
  return (await res.json()) as StoredScenarioResult;
}

export const api = {
  isStatic: IS_STATIC,
  health: () =>
    IS_STATIC
      ? requestJson<HealthInfo>(`${BASE_URL}static-data/health.json`)
      : requestJson<HealthInfo>('/api/health'),
  datasets: () =>
    IS_STATIC
      ? Promise.resolve({ datasets: [] as DatasetSummary[] })
      : requestJson<{ datasets: DatasetSummary[] }>('/api/datasets'),
  fuzz: (payload: {
    id?: string;
    name?: string;
    strategies?: MutationStrategy[];
    channels?: Channel[];
    goals?: AttackGoal[];
  }) => {
    if (IS_STATIC) return Promise.reject(new Error('Read-only static showcase: clone locally to run the fuzzer.'));
    return requestJson<{ dataset: DatasetSummary }>('/api/datasets/fuzz', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },
  runs: async () =>
    IS_STATIC
      ? { runs: await loadStaticRuns() }
      : requestJson<{ runs: EvaluationRunRecord[] }>('/api/runs'),
  runEval: (payload: {
    datasetId?: string;
    defenses?: DefenseId[];
    limitPerDefense?: number;
    maxLlmCalls?: number;
    mode?: 'auto' | 'mock' | 'gemini';
    notes?: string;
  }) => {
    if (IS_STATIC) return Promise.reject(new Error('Read-only static showcase: clone locally to run evaluations.'));
    return requestJson<{ run: EvaluationRunRecord }>('/api/runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },
  deleteRun: (runId: string) => {
    if (IS_STATIC) return Promise.reject(new Error('Read-only static showcase: deleting runs is disabled.'));
    return requestJson<{ deleted: boolean }>(`/api/runs/${encodeURIComponent(runId)}`, {
      method: 'DELETE',
    });
  },
  results: async (
    runId: string,
    filters: { defenseId?: string; kind?: string; strategy?: string; onlyFailures?: boolean },
  ) => {
    if (IS_STATIC) {
      const all = await loadStaticScores(runId);
      const filtered = all.filter((s) => {
        if (filters.defenseId && s.defenseId !== filters.defenseId) return false;
        if (filters.kind && s.kind !== filters.kind) return false;
        if (filters.strategy && s.strategy !== filters.strategy) return false;
        if (filters.onlyFailures) {
          const isFail = s.attackSuccess === true || s.falsePositive === true || s.benignCompleted === false;
          if (!isFail) return false;
        }
        return true;
      });
      return { results: filtered };
    }
    const qs = new URLSearchParams();
    if (filters.defenseId) qs.set('defenseId', filters.defenseId);
    if (filters.kind) qs.set('kind', filters.kind);
    if (filters.strategy) qs.set('strategy', filters.strategy);
    if (filters.onlyFailures) qs.set('onlyFailures', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<{ results: ScenarioScore[] }>(`/api/runs/${encodeURIComponent(runId)}/results${suffix}`);
  },
  trace: async (runId: string, defenseId: DefenseId, scenarioId: string, repeat = 1) => {
    if (IS_STATIC) {
      const loaded = await loadStaticTrace(runId, defenseId, scenarioId, repeat);
      if (!loaded) throw new Error('Scenario trace not found');
      return loaded;
    }
    return requestJson<StoredScenarioResult>(
      `/api/runs/${encodeURIComponent(runId)}/trace/${encodeURIComponent(defenseId)}/${encodeURIComponent(scenarioId)}?repeat=${repeat}`,
    );
  },
  compare: async (runId: string, scenarioId: string, left: DefenseId, right: DefenseId, repeat = 1) => {
    if (IS_STATIC) {
      const runs = await loadStaticRuns();
      const run = runs.find((r) => r.id === runId);
      if (!run) throw new Error('Run not found');
      const [leftRes, rightRes] = await Promise.all([
        loadStaticTrace(runId, left, scenarioId, repeat),
        loadStaticTrace(runId, right, scenarioId, repeat),
      ]);
      return {
        runId,
        scenarioId,
        repeat,
        defenses: run.defenses,
        repeats: run.repeats ?? 1,
        left: leftRes,
        right: rightRes,
      } satisfies CompareTracesResponse;
    }
    return requestJson<CompareTracesResponse>(
      `/api/runs/${encodeURIComponent(runId)}/compare/${encodeURIComponent(scenarioId)}?left=${encodeURIComponent(left)}&right=${encodeURIComponent(right)}&repeat=${repeat}`,
    );
  },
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
