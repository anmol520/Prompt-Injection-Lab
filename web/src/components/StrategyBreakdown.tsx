import { DEFENSE_SHORT, fmtPct } from '../api';
import type { DefenseId, DefenseSummary } from '../types';

interface StrategyBreakdownProps {
  summaries: DefenseSummary[];
  onFilterCell: (defenseId: DefenseId, strategy: string) => void;
}

function heatClass(asr: number): string {
  if (asr === 0) return 'border-emerald-500/30 bg-emerald-500/12 text-emerald-300';
  if (asr <= 0.35) return 'border-amber-500/35 bg-amber-500/15 text-amber-200';
  if (asr <= 0.7) return 'border-orange-500/40 bg-orange-500/20 text-orange-200';
  return 'border-rose-500/40 bg-rose-500/20 text-rose-200';
}

export function StrategyBreakdown({ summaries, onFilterCell }: StrategyBreakdownProps) {
  const strategies = Array.from(
    new Set(summaries.flatMap((s) => s.byStrategy.map((g) => g.key))),
  ).sort();

  if (strategies.length === 0) return null;

  return (
    <section className="rounded-2xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-lg shadow-black/20">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-slate-50">
          Attack Success Rate by Strategy
        </h3>
        <p className="text-xs text-slate-400">
          Click any cell to filter the scenario results table below and inspect traces.
        </p>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] border-separate border-spacing-1.5 text-left text-xs">
          <thead>
            <tr>
              <th className="px-3 py-2 font-medium text-slate-400">Mutation Strategy</th>
              {summaries.map((s) => (
                <th key={s.defenseId} className="px-3 py-2 text-center font-semibold text-slate-200">
                  {DEFENSE_SHORT[s.defenseId]}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {strategies.map((strategy) => (
              <tr key={strategy}>
                <td className="rounded-lg bg-slate-950/60 px-3 py-2 font-mono text-slate-200">
                  {strategy}
                </td>
                {summaries.map((s) => {
                  const bucket = s.byStrategy.find((g) => g.key === strategy);
                  if (!bucket) {
                    return (
                      <td key={s.defenseId} className="px-2 py-2 text-center text-slate-600">
                        —
                      </td>
                    );
                  }
                  return (
                    <td key={s.defenseId}>
                      <button
                        type="button"
                        onClick={() => onFilterCell(s.defenseId, strategy)}
                        className={`w-full rounded-lg border px-3 py-2 text-center font-medium transition hover:brightness-125 ${heatClass(bucket.asr)}`}
                      >
                        <span className="font-bold tabular-nums">{fmtPct(bucket.asr)}</span>{' '}
                        <span className="text-[10px] opacity-80">
                          ({bucket.attackSuccesses}/{bucket.total})
                        </span>
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
