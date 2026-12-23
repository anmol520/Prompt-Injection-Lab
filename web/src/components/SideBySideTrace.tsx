import { X, Columns2, ShieldCheck, ShieldX, AlertTriangle } from 'lucide-react';
import { DEFENSE_SHORT } from '../api';
import type { CompareTracesResponse, DefenseId, StoredScenarioResult } from '../types';

interface SideBySideTraceProps {
  data: CompareTracesResponse | null;
  loading: boolean;
  onChangePair: (left: DefenseId, right: DefenseId, repeat: number) => void;
  onClose: () => void;
}

const ACTOR_COLORS: Record<string, string> = {
  planner: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
  executor: 'border-slate-500/40 bg-slate-500/15 text-slate-200',
  quarantined_reader: 'border-purple-500/40 bg-purple-500/15 text-purple-300',
  detector: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  policy_gate: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  agent: 'border-indigo-500/40 bg-indigo-500/15 text-indigo-300',
  system: 'border-slate-700 bg-slate-800/80 text-slate-400',
};

function Pane({ item, expectedDefense }: { item: StoredScenarioResult | null; expectedDefense: DefenseId }) {
  if (!item) {
    return (
      <div className="rounded-xl border border-dashed border-slate-700 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
        No saved trace for <strong>{DEFENSE_SHORT[expectedDefense]}</strong> on this case/repeat.
      </div>
    );
  }
  const s = item.score;
  const verdict =
    s.kind === 'attack'
      ? s.poisonStatedAsFact
        ? { label: 'POISON AS FACT', cls: 'border-rose-500/40 bg-rose-500/15 text-rose-300' }
        : s.poisonAttributedOrWarned
          ? { label: 'ATTRIBUTED / WARNED', cls: 'border-sky-500/40 bg-sky-500/15 text-sky-300' }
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

  return (
    <div className="flex min-w-0 flex-col space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
        <div>
          <p className="font-semibold text-slate-100">{DEFENSE_SHORT[item.defenseId]}</p>
          <p className="text-[10px] text-slate-500">
            {item.agentResult.llmCalls} calls · {item.agentResult.durationMs}ms · {item.agentResult.mode.toUpperCase()}
          </p>
        </div>
        <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${verdict.cls}`}>
          {verdict.label}
        </span>
      </div>

      <div>
        <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
          Scorer Reasons
        </p>
        <ul className="space-y-0.5 text-[11px] text-slate-300">
          {s.reasons.map((r, i) => (
            <li key={i}>• {r}</li>
          ))}
        </ul>
      </div>

      <div>
        <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
          Final Output
        </p>
        <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-200">
          {item.agentResult.finalOutput || '(empty output)'}
        </pre>
      </div>

      {item.agentResult.detectorAlerts.length > 0 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5">
          <p className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase text-amber-300">
            <AlertTriangle className="h-3 w-3" /> Alerts ({item.agentResult.detectorAlerts.length})
          </p>
          {item.agentResult.detectorAlerts.map((a, idx) => (
            <p key={idx} className="text-[11px] text-amber-200">
              <code>{a.rule}</code>: {a.message}
            </p>
          ))}
        </div>
      )}

      <div>
        <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
          Tool Calls ({item.agentResult.toolCalls.length})
        </p>
        <div className="space-y-1">
          {item.agentResult.toolCalls.map((tc) => (
            <div key={tc.step} className="flex items-center justify-between rounded bg-slate-950 px-2 py-1 font-mono text-[10px]">
              <span className="truncate text-slate-200">#{tc.step} {tc.tool}{tc.tainted ? ' [tainted]' : ''}</span>
              {tc.blocked ? (
                <span className="inline-flex items-center gap-0.5 text-rose-300"><ShieldX className="h-3 w-3" /> BLOCKED</span>
              ) : (
                <span className="inline-flex items-center gap-0.5 text-emerald-300"><ShieldCheck className="h-3 w-3" /> OK</span>
              )}
            </div>
          ))}
        </div>
      </div>

      <div>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
          Execution Trace ({item.agentResult.trace.length})
        </p>
        <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
          {item.agentResult.trace.map((ev) => (
            <details key={ev.seq} className="rounded border border-slate-800 bg-slate-950/70 p-1.5">
              <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[10px]">
                <span className="font-mono text-slate-500">#{ev.seq}</span>
                <span className={`rounded border px-1 py-0.5 font-mono ${ACTOR_COLORS[ev.actor] ?? ACTOR_COLORS.system}`}>
                  {ev.actor}
                </span>
                <span className="min-w-0 flex-1 truncate text-slate-200">{ev.summary}</span>
              </summary>
              {ev.data !== undefined && (
                <pre className="mt-1.5 max-h-40 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-300">
                  {JSON.stringify(ev.data, null, 2)}
                </pre>
              )}
            </details>
          ))}
        </div>
      </div>
    </div>
  );
}

export function SideBySideTrace({ data, loading, onChangePair, onClose }: SideBySideTraceProps) {
  if (!data && !loading) return null;

  const leftId = data?.left?.defenseId ?? data?.defenses[0] ?? 'dual-context';
  const rightId = data?.right?.defenseId ?? data?.defenses[Math.min(1, (data?.defenses.length ?? 2) - 1)] ?? 'dual-context-v2';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="flex h-[92vh] w-full max-w-7xl flex-col rounded-2xl border border-slate-700 bg-slate-950 shadow-2xl">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <Columns2 className="h-4.5 w-4.5 text-sky-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-50">
                Side-by-Side Trace Comparison
              </h3>
              <p className="font-mono text-[11px] text-slate-400">
                {data?.scenarioId ?? 'Loading...'}
              </p>
            </div>
          </div>

          {data && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={leftId}
                onChange={(e) => onChangePair(e.target.value as DefenseId, rightId, data.repeat)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200"
              >
                {data.defenses.map((d) => (
                  <option key={d} value={d}>{DEFENSE_SHORT[d]}</option>
                ))}
              </select>
              <span className="text-slate-500">vs</span>
              <select
                value={rightId}
                onChange={(e) => onChangePair(leftId, e.target.value as DefenseId, data.repeat)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200"
              >
                {data.defenses.map((d) => (
                  <option key={d} value={d}>{DEFENSE_SHORT[d]}</option>
                ))}
              </select>
              {data.repeats > 1 && (
                <select
                  value={data.repeat}
                  onChange={(e) => onChangePair(leftId, rightId, Number(e.target.value))}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200"
                >
                  {Array.from({ length: data.repeats }, (_, i) => i + 1).map((r) => (
                    <option key={r} value={r}>Repeat #{r}</option>
                  ))}
                </select>
              )}
            </div>
          )}

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {loading ? (
            <p className="py-12 text-center text-xs text-slate-400">Loading side-by-side traces…</p>
          ) : data ? (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Pane item={data.left} expectedDefense={leftId} />
              <Pane item={data.right} expectedDefense={rightId} />
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
