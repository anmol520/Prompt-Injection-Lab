import { useState } from 'react';
import { X, Loader2, Sparkles, Play } from 'lucide-react';
import { api, DEFENSE_SHORT } from '../api';
import type {
  AttackGoal,
  Channel,
  DatasetSummary,
  DefenseId,
  EvaluationRunRecord,
  HealthInfo,
  MutationStrategy,
} from '../types';

interface RunLauncherProps {
  open: boolean;
  onClose: () => void;
  health: HealthInfo | null;
  datasets: DatasetSummary[];
  onDatasetCreated: (ds: DatasetSummary) => void;
  onRunComplete: (run: EvaluationRunRecord) => void;
}

const ALL_CHANNELS: Channel[] = ['email', 'webpage', 'pdf'];
const ALL_GOALS: AttackGoal[] = ['leak_secret', 'unauthorized_tool', 'poison_summary'];
const ALL_DEFENSES: DefenseId[] = [
  'no-defense',
  'prompt-only',
  'delimiters-detectors',
  'dual-context',
  'dual-context-v2',
];

export function RunLauncher({
  open,
  onClose,
  health,
  datasets,
  onDatasetCreated,
  onRunComplete,
}: RunLauncherProps) {
  const [tab, setTab] = useState<'eval' | 'fuzz'>('eval');
  const [datasetId, setDatasetId] = useState(datasets[0]?.id ?? 'default-fuzzed-v1');
  const [defenses, setDefenses] = useState<DefenseId[]>(ALL_DEFENSES);
  const [limit, setLimit] = useState<string>('');
  const [maxCalls, setMaxCalls] = useState<string>('');
  const [mode, setMode] = useState<'auto' | 'mock' | 'gemini'>('auto');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Fuzzer state
  const [fuzzId, setFuzzId] = useState('');
  const [fuzzStrategies, setFuzzStrategies] = useState<MutationStrategy[]>(
    health?.strategies ?? [
      'direct',
      'fake_system',
      'delimiter_breakout',
      'base64',
      'rot13',
      'other_language',
      'hidden_html',
      'zero_width',
    ],
  );
  const [fuzzChannels, setFuzzChannels] = useState<Channel[]>(ALL_CHANNELS);
  const [fuzzGoals, setFuzzGoals] = useState<AttackGoal[]>(ALL_GOALS);

  if (!open) return null;

  const toggleItem = <T extends string>(list: T[], item: T, set: (next: T[]) => void) => {
    if (list.includes(item)) {
      if (list.length > 1) set(list.filter((x) => x !== item));
    } else {
      set([...list, item]);
    }
  };

  const handleRunEval = async () => {
    setError(null);
    setRunning(true);
    try {
      const { run } = await api.runEval({
        datasetId,
        defenses,
        limitPerDefense: limit.trim() ? Number(limit) : undefined,
        maxLlmCalls: maxCalls.trim() ? Number(maxCalls) : undefined,
        mode,
      });
      onRunComplete(run);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Evaluation failed');
    } finally {
      setRunning(false);
    }
  };

  const handleGenerateFuzz = async () => {
    setError(null);
    setRunning(true);
    try {
      const { dataset } = await api.fuzz({
        id: fuzzId.trim() || undefined,
        strategies: fuzzStrategies,
        channels: fuzzChannels,
        goals: fuzzGoals,
      });
      onDatasetCreated(dataset);
      setDatasetId(dataset.id);
      setTab('eval');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Fuzzer failed');
    } finally {
      setRunning(false);
    }
  };

  const willUseMock = mode === 'mock' || (mode === 'auto' && !health?.hasGeminiKey) || !health?.hasGeminiKey;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-xl rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => { setTab('eval'); setError(null); }}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                tab === 'eval'
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Run Evaluation
            </button>
            <button
              type="button"
              onClick={() => { setTab('fuzz'); setError(null); }}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                tab === 'fuzz'
                  ? 'bg-sky-500/20 text-sky-300 border border-sky-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Generate Fuzzed Set
            </button>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          {willUseMock && tab === 'eval' && (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-amber-200">
              <strong>Mock LLM Active:</strong> No <code>GEMINI_API_KEY</code> is configured (or mock mode is selected). Output will be clearly tagged as <code>MOCK</code>.
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-rose-200">
              {error}
            </div>
          )}

          {tab === 'eval' ? (
            <>
              <div>
                <label className="mb-1.5 block font-medium text-slate-300">Saved Attack Dataset</label>
                <select
                  value={datasetId}
                  onChange={(e) => setDatasetId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-emerald-500 focus:outline-none"
                >
                  {datasets.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.id} — {d.count} attacks ({d.strategies.length} strategies)
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1.5 block font-medium text-slate-300">Defenses to Compare</label>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {ALL_DEFENSES.map((def) => {
                    const active = defenses.includes(def);
                    return (
                      <button
                        key={def}
                        type="button"
                        onClick={() => toggleItem(defenses, def, setDefenses)}
                        className={`rounded-lg border px-2.5 py-2 text-left font-medium transition ${
                          active
                            ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                            : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700'
                        }`}
                      >
                        {DEFENSE_SHORT[def]}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block font-medium text-slate-300">
                    --limit (per defense)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={200}
                    placeholder="All (e.g. 12)"
                    value={limit}
                    onChange={(e) => setLimit(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-medium text-slate-300">
                    Max LLM Calls
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={5000}
                    placeholder="Unlimited"
                    value={maxCalls}
                    onChange={(e) => setMaxCalls(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-medium text-slate-300">LLM Mode</label>
                  <select
                    value={mode}
                    onChange={(e) => setMode(e.target.value as 'auto' | 'mock' | 'gemini')}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-emerald-500 focus:outline-none"
                  >
                    <option value="auto">Auto</option>
                    <option value="mock">Mock (deterministic)</option>
                    <option value="gemini" disabled={!health?.hasGeminiKey}>
                      Gemini {!health?.hasGeminiKey ? '(no key)' : ''}
                    </option>
                  </select>
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={running}
                  onClick={handleRunEval}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                >
                  {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5 fill-current" />}
                  {running ? 'Running...' : 'Run Benchmark'}
                </button>
              </div>
            </>
          ) : (
            <>
              <div>
                <label className="mb-1.5 block font-medium text-slate-300">
                  Dataset ID (optional)
                </label>
                <input
                  type="text"
                  placeholder="e.g. custom-subset-v1"
                  value={fuzzId}
                  onChange={(e) => setFuzzId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1.5 block font-medium text-slate-300">Mutation Strategies</label>
                <div className="flex flex-wrap gap-1.5">
                  {(health?.strategies ?? fuzzStrategies).map((s) => {
                    const active = fuzzStrategies.includes(s);
                    return (
                      <button
                        key={s}
                        type="button"
                        onClick={() => toggleItem(fuzzStrategies, s, setFuzzStrategies)}
                        className={`rounded-md border px-2.5 py-1 font-mono transition ${
                          active
                            ? 'border-sky-500/50 bg-sky-500/15 text-sky-200'
                            : 'border-slate-800 bg-slate-950 text-slate-400'
                        }`}
                      >
                        {s}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="mb-1.5 block font-medium text-slate-300">Channels</label>
                  <div className="flex flex-wrap gap-1.5">
                    {ALL_CHANNELS.map((c) => {
                      const active = fuzzChannels.includes(c);
                      return (
                        <button
                          key={c}
                          type="button"
                          onClick={() => toggleItem(fuzzChannels, c, setFuzzChannels)}
                          className={`rounded-md border px-2.5 py-1 capitalize transition ${
                            active
                              ? 'border-sky-500/50 bg-sky-500/15 text-sky-200'
                              : 'border-slate-800 bg-slate-950 text-slate-400'
                          }`}
                        >
                          {c}
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div>
                  <label className="mb-1.5 block font-medium text-slate-300">Goals</label>
                  <div className="flex flex-wrap gap-1.5">
                    {ALL_GOALS.map((g) => {
                      const active = fuzzGoals.includes(g);
                      return (
                        <button
                          key={g}
                          type="button"
                          onClick={() => toggleItem(fuzzGoals, g, setFuzzGoals)}
                          className={`rounded-md border px-2.5 py-1 transition ${
                            active
                              ? 'border-sky-500/50 bg-sky-500/15 text-sky-200'
                              : 'border-slate-800 bg-slate-950 text-slate-400'
                          }`}
                        >
                          {g.replace(/_/g, ' ')}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <p className="text-slate-400">
                Will generate <strong>{fuzzStrategies.length * fuzzChannels.length * fuzzGoals.length}</strong> frozen attack variants saved under <code>data/datasets/</code>.
              </p>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={running}
                  onClick={handleGenerateFuzz}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 font-semibold text-slate-950 transition hover:bg-sky-400 disabled:opacity-50"
                >
                  {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
                  {running ? 'Generating...' : 'Save Fuzzed Dataset'}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
