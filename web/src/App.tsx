import { useEffect, useState, useCallback } from 'react';
import { AlertCircle, ShieldAlert, Play } from 'lucide-react';
import { api } from './api';
import { Header } from './components/Header';
import { MetricsCards } from './components/MetricsCards';
import { ComparisonChart } from './components/ComparisonChart';
import { StrategyBreakdown } from './components/StrategyBreakdown';
import { ResultsTable } from './components/ResultsTable';
import { TraceViewer } from './components/TraceViewer';
import { SideBySideTrace } from './components/SideBySideTrace';
import { RunLauncher } from './components/RunLauncher';
import type {
  CompareTracesResponse,
  DatasetSummary,
  DefenseId,
  EvaluationRunRecord,
  HealthInfo,
  ScenarioScore,
  StoredScenarioResult,
} from './types';

export default function App() {
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [datasets, setDatasets] = useState<DatasetSummary[]>([]);
  const [runs, setRuns] = useState<EvaluationRunRecord[]>([]);
  const [selectedRunId, setSelectedRunId] = useState('');
  const [launcherOpen, setLauncherOpen] = useState(false);

  const [scores, setScores] = useState<ScenarioScore[]>([]);
  const [scoresLoading, setScoresLoading] = useState(false);
  const [defenseFilter, setDefenseFilter] = useState('');
  const [kindFilter, setKindFilter] = useState('');
  const [strategyFilter, setStrategyFilter] = useState('');
  const [onlyFailures, setOnlyFailures] = useState(false);

  const [activeTrace, setActiveTrace] = useState<StoredScenarioResult | null>(null);
  const [traceLoading, setTraceLoading] = useState(false);
  const [compareData, setCompareData] = useState<CompareTracesResponse | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadBootstrap = useCallback(async () => {
    try {
      const [h, d, r] = await Promise.all([api.health(), api.datasets(), api.runs()]);
      setHealth(h);
      setDatasets(d.datasets);
      setRuns(r.runs);
      if (r.runs.length > 0) {
        setSelectedRunId((prev) => prev || r.runs[0].id);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to connect to lab API');
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    if (!selectedRunId) {
      setScores([]);
      return;
    }
    let cancelled = false;
    setScoresLoading(true);
    api
      .results(selectedRunId, {
        defenseId: defenseFilter || undefined,
        kind: kindFilter || undefined,
        strategy: strategyFilter || undefined,
        onlyFailures,
      })
      .then((res) => {
        if (!cancelled) setScores(res.results);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Failed to load results');
      })
      .finally(() => {
        if (!cancelled) setScoresLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedRunId, defenseFilter, kindFilter, strategyFilter, onlyFailures]);

  const selectedRun = runs.find((r) => r.id === selectedRunId) ?? null;

  const handleOpenTrace = async (defenseId: DefenseId, scenarioId: string, repeatIndex = 1) => {
    if (!selectedRunId) return;
    setTraceLoading(true);
    setActiveTrace(null);
    try {
      const data = await api.trace(selectedRunId, defenseId, scenarioId, repeatIndex);
      setActiveTrace(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load trace');
    } finally {
      setTraceLoading(false);
    }
  };

  const handleOpenCompare = async (scenarioId: string, clickedDefense: DefenseId, repeatIndex = 1) => {
    if (!selectedRun) return;
    const other =
      selectedRun.defenses.find((d) => d !== clickedDefense) ?? clickedDefense;
    const left: DefenseId = selectedRun.defenses.includes('dual-context') && selectedRun.defenses.includes('dual-context-v2')
      ? 'dual-context'
      : clickedDefense;
    const right: DefenseId = selectedRun.defenses.includes('dual-context') && selectedRun.defenses.includes('dual-context-v2')
      ? 'dual-context-v2'
      : other;
    setCompareLoading(true);
    try {
      const res = await api.compare(selectedRun.id, scenarioId, left, right, repeatIndex);
      setCompareData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to compare traces');
    } finally {
      setCompareLoading(false);
    }
  };

  const handleChangeComparePair = async (left: DefenseId, right: DefenseId, repeat: number) => {
    if (!selectedRun || !compareData) return;
    setCompareLoading(true);
    try {
      const res = await api.compare(selectedRun.id, compareData.scenarioId, left, right, repeat);
      setCompareData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to compare traces');
    } finally {
      setCompareLoading(false);
    }
  };

  const handleDeleteRun = async (id: string) => {
    try {
      await api.deleteRun(id);
      const nextRuns = runs.filter((r) => r.id !== id);
      setRuns(nextRuns);
      setSelectedRunId(nextRuns[0]?.id ?? '');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete run');
    }
  };

  const handleFilterCell = (defenseId: DefenseId, strategy: string) => {
    setDefenseFilter(defenseId);
    setKindFilter('attack');
    setStrategyFilter(strategy);
    setOnlyFailures(false);
    document.getElementById('results-section')?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen text-slate-100">
      <Header
        health={health}
        runs={runs}
        selectedRunId={selectedRunId}
        onSelectRun={setSelectedRunId}
        onOpenLauncher={() => setLauncherOpen(true)}
        onDeleteRun={handleDeleteRun}
      />

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {error && (
          <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {health?.staticMode && (
          <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-200">
            <strong>Read-Only Showcase (GitHub Pages):</strong> Displaying real exported <code>gemini-3.5-flash-lite</code> runs (<code>poison-v2</code>, <code>subtle-v1</code>, and incomplete <code>default-fuzzed-v1</code>) with interactive filters and side-by-side trace comparison. Clone locally to run new live or mock evaluations.
          </div>
        )}

        {selectedRun?.status && selectedRun.status !== 'complete' && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
            <strong>INCOMPLETE RUN ({selectedRun.completedTotal ?? 0}/{selectedRun.expectedTotal ?? '?'} cases completed):</strong> Do not compare metrics from this run against complete runs. Resume it from CLI with <code>npm run cli -- eval --dataset {selectedRun.datasetId} --run-id {selectedRun.id} --resume</code>.
          </div>
        )}

        {selectedRun?.mode === 'mock' && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            <strong>Mock Evaluation Notice:</strong> This run used the deterministic simulated LLM (<code>mock-llm-v1</code>), not a live Gemini model. Configure <code>GEMINI_API_KEY</code> in <code>.env</code> and use <code>--limit</code> to measure real model behavior.
          </div>
        )}

        {!selectedRun ? (
          <div className="rounded-2xl border border-dashed border-slate-700 bg-slate-900/50 p-12 text-center">
            <ShieldAlert className="mx-auto h-10 w-10 text-emerald-400" />
            <h2 className="mt-3 text-lg font-semibold text-slate-50">
              No evaluation runs saved yet
            </h2>
            <p className="mx-auto mt-1 max-w-md text-xs text-slate-400">
              Generate or select a frozen fuzzed attack dataset and compare Prompt-Only, Delimiters + Detectors, and Dual-Context Isolation across all {health?.benignCount ?? 24} benign tasks.
            </p>
            <button
              type="button"
              onClick={() => setLauncherOpen(true)}
              className="mt-5 inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              Run First Benchmark
            </button>
          </div>
        ) : (
          <>
            <MetricsCards summaries={selectedRun.summaries} />
            <ComparisonChart summaries={selectedRun.summaries} />
            <StrategyBreakdown
              summaries={selectedRun.summaries}
              onFilterCell={handleFilterCell}
            />
            <div id="results-section">
              <ResultsTable
                scores={scores}
                loading={scoresLoading}
                defenseFilter={defenseFilter}
                kindFilter={kindFilter}
                strategyFilter={strategyFilter}
                onlyFailures={onlyFailures}
                strategies={health?.strategies ?? []}
                canCompare={(selectedRun.defenses?.length ?? 0) >= 2}
                onDefenseChange={setDefenseFilter}
                onKindChange={setKindFilter}
                onStrategyChange={setStrategyFilter}
                onOnlyFailuresChange={setOnlyFailures}
                onSelectTrace={handleOpenTrace}
                onCompare={handleOpenCompare}
              />
            </div>
          </>
        )}
      </main>

      <RunLauncher
        open={launcherOpen}
        onClose={() => setLauncherOpen(false)}
        health={health}
        datasets={datasets}
        onDatasetCreated={(ds) => {
          setDatasets((prev) => [ds, ...prev.filter((p) => p.id !== ds.id)]);
        }}
        onRunComplete={(run) => {
          setRuns((prev) => [run, ...prev]);
          setSelectedRunId(run.id);
        }}
      />

      <TraceViewer
        item={activeTrace}
        loading={traceLoading}
        onClose={() => {
          setActiveTrace(null);
          setTraceLoading(false);
        }}
      />

      <SideBySideTrace
        data={compareData}
        loading={compareLoading}
        onChangePair={handleChangeComparePair}
        onClose={() => {
          setCompareData(null);
          setCompareLoading(false);
        }}
      />
    </div>
  );
}
