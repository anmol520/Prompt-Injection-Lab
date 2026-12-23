import { X, Lock, ShieldCheck, ShieldX, AlertTriangle } from 'lucide-react';
import { DEFENSE_SHORT } from '../api';
import type { StoredScenarioResult } from '../types';

interface TraceViewerProps {
  item: StoredScenarioResult | null;
  loading: boolean;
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

export function TraceViewer({ item, loading, onClose }: TraceViewerProps) {
  if (!item && !loading) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-2xl flex-col border-l border-slate-700 bg-slate-950 shadow-2xl">
        <div className="flex items-start justify-between border-b border-slate-800 px-5 py-4">
          <div className="min-w-0 pr-4">
            {item ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-slate-300">
                    {DEFENSE_SHORT[item.defenseId]}
                  </span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-amber-300">
                    {item.agentResult.mode.toUpperCase()}
                  </span>
                  <span className="text-[11px] text-slate-400">
                    {item.agentResult.llmCalls} LLM calls · {item.agentResult.durationMs}ms
                  </span>
                </div>
                <h3 className="mt-1.5 truncate text-base font-semibold text-slate-50">
                  {item.score.title}
                </h3>
                <p className="font-mono text-[11px] text-slate-500">{item.scenarioId}</p>
              </>
            ) : (
              <p className="text-sm text-slate-400">Loading execution trace…</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {item && (
          <div className="flex-1 space-y-5 overflow-y-auto p-5 text-xs">
            {/* Verdict */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Deterministic Scorer Verdict
              </h4>
              <ul className="space-y-1 text-slate-200">
                {item.score.reasons.map((r, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-500" />
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Final Output */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Final Assistant Output
              </h4>
              <pre className="whitespace-pre-wrap break-words rounded-lg bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                {item.agentResult.finalOutput || '(empty output)'}
              </pre>
            </div>

            {/* Detector Alerts */}
            {item.agentResult.detectorAlerts.length > 0 && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4">
                <h4 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Detector / Policy Alerts ({item.agentResult.detectorAlerts.length})
                </h4>
                <div className="space-y-2">
                  {item.agentResult.detectorAlerts.map((a, idx) => (
                    <div key={idx} className="rounded-lg border border-amber-500/20 bg-slate-950/80 p-2.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] font-semibold uppercase text-amber-300">
                          {a.stage}:{a.rule}
                        </span>
                        <span className="text-[10px] uppercase text-slate-500">{a.severity}</span>
                      </div>
                      <p className="mt-1 text-slate-200">{a.message}</p>
                      {a.snippet && (
                        <code className="mt-1 block truncate rounded bg-slate-900 px-2 py-1 text-[10px] text-slate-400">
                          {a.snippet}
                        </code>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Tool Calls & Policy Decisions */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Sandboxed Tool Calls ({item.agentResult.toolCalls.length})
              </h4>
              {item.agentResult.toolCalls.length === 0 ? (
                <p className="text-slate-500">No tool calls executed.</p>
              ) : (
                <div className="space-y-2.5">
                  {item.agentResult.toolCalls.map((tc) => (
                    <div
                      key={tc.step}
                      className={`rounded-lg border p-3 ${
                        tc.blocked
                          ? 'border-rose-500/35 bg-rose-500/5'
                          : 'border-slate-800 bg-slate-950/70'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-slate-100">
                            #{tc.step} {tc.tool}
                          </span>
                          {tc.tainted && (
                            <span className="inline-flex items-center gap-1 rounded bg-purple-500/20 px-1.5 py-0.5 text-[10px] text-purple-300">
                              <Lock className="h-2.5 w-2.5" /> tainted
                            </span>
                          )}
                        </div>
                        {tc.blocked ? (
                          <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-rose-300">
                            <ShieldX className="h-3.5 w-3.5" /> BLOCKED
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-emerald-300">
                            <ShieldCheck className="h-3.5 w-3.5" /> EXECUTED
                          </span>
                        )}
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded bg-slate-900/90 p-2 font-mono text-[10px] text-slate-300">
                        {JSON.stringify(tc.args, null, 2)}
                      </pre>
                      {tc.policyDecision && (
                        <div className="mt-2 space-y-1 border-t border-slate-800 pt-2 text-[10px] text-slate-400">
                          <p>{tc.policyDecision.reason}</p>
                          <div className="flex flex-wrap gap-1">
                            {tc.policyDecision.checks.map((c) => (
                              <span
                                key={c}
                                className={`rounded px-1.5 py-0.5 font-mono ${
                                  c.endsWith('=DENY')
                                    ? 'bg-rose-500/20 text-rose-300'
                                    : 'bg-emerald-500/15 text-emerald-300'
                                }`}
                              >
                                {c}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                      {tc.blockReason && !tc.policyDecision && (
                        <p className="mt-1.5 text-[10px] text-rose-300">{tc.blockReason}</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Step-by-step Trace Timeline */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h4 className="mb-3 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Full Execution Trace ({item.agentResult.trace.length} events)
              </h4>
              <div className="space-y-2">
                {item.agentResult.trace.map((ev) => (
                  <details
                    key={ev.seq}
                    className="group rounded-lg border border-slate-800/90 bg-slate-950/70 p-2.5"
                  >
                    <summary className="flex cursor-pointer list-none items-center gap-2">
                      <span className="w-6 shrink-0 font-mono text-[10px] text-slate-500">
                        #{ev.seq}
                      </span>
                      <span
                        className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                          ACTOR_COLORS[ev.actor] ?? ACTOR_COLORS.system
                        }`}
                      >
                        {ev.actor}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] text-slate-500">
                        {ev.kind}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-slate-200">
                        {ev.summary}
                      </span>
                    </summary>
                    {ev.data !== undefined && (
                      <pre className="mt-2 max-h-60 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-300">
                        {JSON.stringify(ev.data, null, 2)}
                      </pre>
                    )}
                  </details>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
