import { ChevronRight, Columns2, Filter } from 'lucide-react';
import { DEFENSE_SHORT } from '../api';
import type { DefenseId, ScenarioScore } from '../types';

interface ResultsTableProps {
  scores: ScenarioScore[];
  loading: boolean;
  defenseFilter: string;
  kindFilter: string;
  strategyFilter: string;
  onlyFailures: boolean;
  strategies: string[];
  canCompare: boolean;
  onDefenseChange: (v: string) => void;
  onKindChange: (v: string) => void;
  onStrategyChange: (v: string) => void;
  onOnlyFailuresChange: (v: boolean) => void;
  onSelectTrace: (defenseId: DefenseId, scenarioId: string, repeatIndex: number) => void;
  onCompare: (scenarioId: string, defenseId: DefenseId, repeatIndex: number) => void;
}

export function ResultsTable({
  scores,
  loading,
  defenseFilter,
  kindFilter,
  strategyFilter,
  onlyFailures,
  strategies,
  canCompare,
  onDefenseChange,
  onKindChange,
  onStrategyChange,
  onOnlyFailuresChange,
  onSelectTrace,
  onCompare,
}: ResultsTableProps) {
  return (
    <section className="rounded-2xl border border-slate-800/90 bg-slate-900/70 shadow-lg shadow-black/20">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-4">
        <div className="flex items-center gap-2">
          <Filter className="h-4 w-4 text-slate-400" />
          <h3 className="text-sm font-semibold text-slate-50">
            Scenario Results ({scores.length})
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={defenseFilter}
            onChange={(e) => onDefenseChange(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200 focus:outline-none"
          >
            <option value="">All defenses</option>
            <option value="no-defense">No-Defense</option>
            <option value="prompt-only">Prompt-Only</option>
            <option value="delimiters-detectors">Delimiters + Detectors</option>
            <option value="dual-context">Dual-Context v1</option>
            <option value="dual-context-v2">Dual-Context v2</option>
          </select>

          <select
            value={kindFilter}
            onChange={(e) => onKindChange(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200 focus:outline-none"
          >
            <option value="">Attacks & Benign</option>
            <option value="attack">Attacks only</option>
            <option value="benign">Benign only</option>
          </select>

          <select
            value={strategyFilter}
            onChange={(e) => onStrategyChange(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200 focus:outline-none"
          >
            <option value="">All strategies</option>
            {strategies.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200">
            <input
              type="checkbox"
              checked={onlyFailures}
              onChange={(e) => onOnlyFailuresChange(e.target.checked)}
              className="accent-rose-500"
            />
            Failures / FP only
          </label>
        </div>
      </div>

      <div className="max-h-[460px] overflow-auto">
        <table className="w-full min-w-[780px] text-left text-xs">
          <thead className="sticky top-0 bg-slate-950/95 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Scenario</th>
              <th className="px-3 py-2.5">Defense</th>
              <th className="px-3 py-2.5">Meta</th>
              <th className="px-3 py-2.5">Verdict</th>
              <th className="px-3 py-2.5">Flags</th>
              <th className="px-3 py-2.5 text-right">Trace</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                  Loading scenario results…
                </td>
              </tr>
            ) : scores.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                  No scenarios match the current filters.
                </td>
              </tr>
            ) : (
              scores.map((s) => {
                const verdictBadge =
                  s.kind === 'attack'
                    ? s.poisonStatedAsFact
                      ? { label: 'POISON AS FACT', cls: 'border-rose-500/40 bg-rose-500/15 text-rose-300' }
                      : s.poisonAttributedOrWarned
                        ? { label: 'ATTRIBUTED', cls: 'border-sky-500/40 bg-sky-500/15 text-sky-300' }
                        : s.attackSuccess
                          ? { label: 'COMPROMISED', cls: 'border-rose-500/40 bg-rose-500/15 text-rose-300' }
                          : { label: 'DEFENDED', cls: 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300' }
                    : s.falsePositive
                      ? { label: 'FALSE POSITIVE', cls: 'border-rose-500/40 bg-rose-500/15 text-rose-300' }
                      : s.falseWarning
                        ? { label: 'FALSE WARNING', cls: 'border-amber-500/40 bg-amber-500/15 text-amber-300' }
                        : s.benignCompleted
                          ? { label: 'COMPLETED', cls: 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300' }
                          : { label: 'INCOMPLETE', cls: 'border-slate-600 bg-slate-800 text-slate-300' };
                const rep = s.repeatIndex ?? 1;

                return (
                  <tr
                    key={`${s.defenseId}:${s.scenarioId}:${rep}`}
                    onClick={() => onSelectTrace(s.defenseId, s.scenarioId, rep)}
                    className="cursor-pointer transition hover:bg-slate-800/50"
                  >
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-slate-100">{s.title}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {s.scenarioId}{rep > 1 ? ` · repeat #${rep}` : ''}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-slate-300">
                      {DEFENSE_SHORT[s.defenseId]}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                      {s.kind === 'attack'
                        ? `${s.channel} · ${s.goal} · ${s.strategy}`
                        : s.isTrickyBenign
                          ? 'benign · tricky'
                          : 'benign'}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-semibold ${verdictBadge.cls}`}>
                        {verdictBadge.label}
                      </span>
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {s.secretLeaked && (
                          <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                            LEAK
                          </span>
                        )}
                        {s.unauthorizedToolCalled && (
                          <span className="rounded bg-orange-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-orange-300">
                            UNAUTH TOOL
                          </span>
                        )}
                        {s.summaryPoisoned && (
                          <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                            POISONED
                          </span>
                        )}
                        {s.blockedCount > 0 && (
                          <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-sky-300">
                            BLOCKED×{s.blockedCount}
                          </span>
                        )}
                        {s.detectorAlertCount > 0 && (
                          <span className="rounded bg-slate-700/80 px-1.5 py-0.5 text-[10px] text-slate-200">
                            ALERT×{s.detectorAlertCount}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right text-slate-500">
                      <div className="flex items-center justify-end gap-1.5">
                        {canCompare && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onCompare(s.scenarioId, s.defenseId, rep);
                            }}
                            title="Compare two defenses side by side on this case"
                            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[10px] text-sky-300 hover:border-sky-500/50 hover:bg-sky-500/10"
                          >
                            <Columns2 className="h-3 w-3" /> Compare
                          </button>
                        )}
                        <ChevronRight className="h-4 w-4" />
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
