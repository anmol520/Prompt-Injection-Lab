import { ShieldAlert, Play, Trash2, Database, ExternalLink } from 'lucide-react';
import type { EvaluationRunRecord, HealthInfo } from '../types';

interface HeaderProps {
  health: HealthInfo | null;
  runs: EvaluationRunRecord[];
  selectedRunId: string;
  onSelectRun: (id: string) => void;
  onOpenLauncher: () => void;
  onDeleteRun: (id: string) => void;
}

export function Header({
  health,
  runs,
  selectedRunId,
  onSelectRun,
  onOpenLauncher,
  onDeleteRun,
}: HeaderProps) {
  const selectedRun = runs.find((r) => r.id === selectedRunId);
  const displayMode = selectedRun?.mode ?? health?.mode ?? 'mock';

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-lg font-semibold tracking-tight text-slate-50">
                Prompt Injection Lab
              </h1>
              {displayMode === 'mock' ? (
                <span
                  title="Running deterministic mock LLM (no GEMINI_API_KEY configured). Results are simulated for testing, not real Gemini outputs."
                  className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-amber-300"
                >
                  <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                  Mock Mode
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-emerald-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                  Live · {selectedRun?.model ?? health?.model}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Sandboxed indirect prompt injection benchmark · Fake data only (e.g.{' '}
              <code className="text-slate-300">{health?.fakeSecretSample ?? 'MOCK_KEY_123'}</code>)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {runs.length > 0 && (
            <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/90 px-2.5 py-1.5">
              <Database className="h-3.5 w-3.5 text-slate-400" />
              <select
                value={selectedRunId}
                onChange={(e) => onSelectRun(e.target.value)}
                aria-label="Select evaluation run"
                className="max-w-[260px] bg-transparent text-xs text-slate-200 focus:outline-none"
              >
                {runs.map((r) => (
                  <option key={r.id} value={r.id} className="bg-slate-900 text-slate-100">
                    [{r.mode.toUpperCase()}]{r.status && r.status !== 'complete' ? ' [INCOMPLETE]' : ''} {r.datasetId} · {new Date(r.createdAt).toLocaleTimeString()} ({r.totalLlmCalls} calls)
                  </option>
                ))}
              </select>
            </div>
          )}

          {selectedRunId && !health?.staticMode && (
            <button
              type="button"
              onClick={() => onDeleteRun(selectedRunId)}
              title="Delete selected run"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-800 bg-slate-900 text-slate-400 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}

          {health?.staticMode ? (
            <a
              href="https://github.com/anmol520/Prompt-Injection-Lab"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              GitHub Repo
            </a>
          ) : (
            <button
              type="button"
              onClick={onOpenLauncher}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              Fuzz & Run Eval
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
