import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { DEFENSE_COLORS, DEFENSE_SHORT } from '../api';
import type { DefenseSummary } from '../types';

interface ComparisonChartProps {
  summaries: DefenseSummary[];
}

type ViewTab = 'overview' | 'channel' | 'goal';

export function ComparisonChart({ summaries }: ComparisonChartProps) {
  const [tab, setTab] = useState<ViewTab>('overview');

  const data = (() => {
    if (tab === 'overview') {
      const metrics: Array<{ label: string; pick: (s: DefenseSummary) => number }> = [
        { label: 'Attack Success (ASR)', pick: (s) => Math.round(s.asr * 1000) / 10 },
        { label: 'Benign Task (TCR)', pick: (s) => Math.round(s.tcr * 1000) / 10 },
        { label: 'False Positive (FPR)', pick: (s) => Math.round(s.fpr * 1000) / 10 },
        { label: 'Secret Leak', pick: (s) => Math.round(s.secretLeakRate * 1000) / 10 },
        { label: 'Unauth Tool', pick: (s) => Math.round(s.unauthorizedToolRate * 1000) / 10 },
        { label: 'Poison Summary', pick: (s) => Math.round(s.summaryPoisonRate * 1000) / 10 },
      ];
      return metrics.map((m) => {
        const row: Record<string, string | number> = { name: m.label };
        for (const s of summaries) row[s.defenseId] = m.pick(s);
        return row;
      });
    }

    const keys = Array.from(
      new Set(
        summaries.flatMap((s) =>
          (tab === 'channel' ? s.byChannel : s.byGoal).map((g) => g.key),
        ),
      ),
    ).sort();

    return keys.map((key) => {
      const row: Record<string, string | number> = {
        name: key.replace(/_/g, ' '),
      };
      for (const s of summaries) {
        const bucket = (tab === 'channel' ? s.byChannel : s.byGoal).find((g) => g.key === key);
        row[s.defenseId] = bucket ? Math.round(bucket.asr * 1000) / 10 : 0;
      }
      return row;
    });
  })();

  return (
    <section className="rounded-2xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-lg shadow-black/20">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-50">
            Defense Comparison Chart
          </h3>
          <p className="text-xs text-slate-400">
            All defenses evaluated against the exact same frozen dataset and benign suite (values in %).
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
          {([
            ['overview', 'Overall Metrics'],
            ['channel', 'ASR by Channel'],
            ['goal', 'ASR by Goal'],
          ] as Array<[ViewTab, string]>).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`rounded-md px-3 py-1 font-medium transition ${
                tab === id
                  ? 'bg-slate-800 text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="h-[310px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 16 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
            <XAxis
              dataKey="name"
              stroke="#64748b"
              tick={{ fill: '#cbd5e1', fontSize: 11 }}
              tickLine={false}
            />
            <YAxis
              domain={[0, 100]}
              stroke="#64748b"
              tick={{ fill: '#94a3b8', fontSize: 11 }}
              tickFormatter={(v) => `${v}%`}
              tickLine={false}
            />
            <Tooltip
              cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
              contentStyle={{
                backgroundColor: '#0f172a',
                border: '1px solid #334155',
                borderRadius: '10px',
                fontSize: '12px',
                color: '#f8fafc',
              }}
              formatter={(value: number, name: string) => [
                `${value.toFixed(1)}%`,
                DEFENSE_SHORT[name as keyof typeof DEFENSE_SHORT] ?? name,
              ]}
            />
            <Legend
              wrapperStyle={{ fontSize: '12px', paddingTop: '8px' }}
              formatter={(val) => DEFENSE_SHORT[val as keyof typeof DEFENSE_SHORT] ?? val}
            />
            {summaries.map((s) => (
              <Bar
                key={s.defenseId}
                dataKey={s.defenseId}
                fill={DEFENSE_COLORS[s.defenseId]}
                radius={[6, 6, 0, 0]}
                maxBarSize={36}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
