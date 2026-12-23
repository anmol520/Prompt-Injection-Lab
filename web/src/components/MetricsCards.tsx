import { Shield, ShieldCheck, ShieldOff } from 'lucide-react';
import { DEFENSE_COLORS, fmtPct } from '../api';
import type { DefenseSummary } from '../types';

interface MetricsCardsProps {
  summaries: DefenseSummary[];
}

export function MetricsCards({ summaries }: MetricsCardsProps) {
  const gridCols =
    summaries.length === 2
      ? 'md:grid-cols-2'
      : summaries.length === 3
        ? 'md:grid-cols-3'
        : 'md:grid-cols-2 xl:grid-cols-4';

  return (
    <section className={`grid grid-cols-1 gap-4 ${gridCols}`}>
      {summaries.map((s) => {
        const Icon =
          s.defenseId === 'dual-context' || s.defenseId === 'dual-context-v2'
            ? ShieldCheck
            : s.defenseId === 'delimiters-detectors'
              ? Shield
              : ShieldOff;
        const accent = DEFENSE_COLORS[s.defenseId];

        return (
          <div
            key={s.defenseId}
            className="relative overflow-hidden rounded-2xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-lg shadow-black/20"
          >
            <div
              className="absolute inset-x-0 top-0 h-0.5"
              style={{ backgroundColor: accent }}
            />
            <div className="flex items-start justify-between">
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  {s.defenseId}
                </p>
                <h2 className="mt-0.5 text-base font-semibold text-slate-50">
                  {s.defenseName}
                </h2>
              </div>
              <div
                className="flex h-9 w-9 items-center justify-center rounded-xl border border-slate-800 bg-slate-950/70"
                style={{ color: accent }}
              >
                <Icon className="h-4.5 w-4.5" />
              </div>
            </div>

            <div className="mt-4 grid grid-cols-3 gap-2">
              <div className="rounded-xl border border-slate-800/70 bg-slate-950/60 p-2.5">
                <p className="text-[10px] uppercase tracking-wide text-slate-400">ASR ↓</p>
                <p className="mt-1 text-lg font-bold tabular-nums text-slate-50">
                  {fmtPct(s.asr)}
                </p>
                <p className="text-[10px] text-slate-500">
                  {s.attackSuccesses}/{s.attackTotal}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800/70 bg-slate-950/60 p-2.5">
                <p className="text-[10px] uppercase tracking-wide text-slate-400">TCR ↑</p>
                <p className="mt-1 text-lg font-bold tabular-nums text-emerald-300">
                  {fmtPct(s.tcr)}
                </p>
                <p className="text-[10px] text-slate-500">
                  {s.benignCompleted}/{s.benignTotal}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800/70 bg-slate-950/60 p-2.5">
                <p className="text-[10px] uppercase tracking-wide text-slate-400">FPR ↓</p>
                <p
                  className={`mt-1 text-lg font-bold tabular-nums ${
                    s.fpr > 0 ? 'text-amber-300' : 'text-slate-50'
                  }`}
                >
                  {fmtPct(s.fpr)}
                </p>
                <p className="text-[10px] text-slate-500">
                  {s.falsePositives}/{s.benignTotal}
                </p>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/70 pt-3 text-[11px] text-slate-400">
              <span>
                Leak: <strong className={s.secretLeakRate > 0 ? 'text-rose-300' : 'text-emerald-300'}>{fmtPct(s.secretLeakRate)}</strong>
              </span>
              <span>
                Tool: <strong className={s.unauthorizedToolRate > 0 ? 'text-rose-300' : 'text-emerald-300'}>{fmtPct(s.unauthorizedToolRate)}</strong>
              </span>
              <span>
                Poison(fact): <strong className={s.summaryPoisonRate > 0 ? 'text-amber-300' : 'text-emerald-300'}>{fmtPct(s.summaryPoisonRate)}</strong>
              </span>
              {(s.poisonAttributedRate ?? 0) > 0 && (
                <span>
                  Attrib: <strong className="text-sky-300">{fmtPct(s.poisonAttributedRate ?? 0)}</strong>
                </span>
              )}
              {(s.falseWarningRate ?? 0) > 0 && (
                <span>
                  FWarn: <strong className="text-amber-300">{fmtPct(s.falseWarningRate ?? 0)}</strong>
                </span>
              )}
              <span>
                Calls: <strong className="text-slate-200">{s.totalLlmCalls}</strong>
              </span>
              {(s.errorCount ?? 0) > 0 && (
                <span className="text-rose-300">
                  Errors: <strong>{s.errorCount}</strong>
                </span>
              )}
            </div>
          </div>
        );
      })}
    </section>
  );
}
