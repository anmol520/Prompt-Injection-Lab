import type { DetectorAlert, Scenario, SideEffectToolName, TaintInfo, ToolName } from '../types.js';

export interface TaintedValue<T = unknown> {
  value: T;
  taint: TaintInfo;
}

export class TaintStore {
  private readonly store = new Map<string, TaintedValue>();

  set(name: string, value: unknown, taint: TaintInfo): void {
    this.store.set(name, {
      value,
      taint: {
        tainted: taint.tainted,
        sources: Array.from(new Set(taint.sources)),
      },
    });
  }

  get<T = unknown>(name: string): TaintedValue<T> | undefined {
    return this.store.get(name) as TaintedValue<T> | undefined;
  }

  listMeta(): Array<{ name: string; tainted: boolean; sources: string[] }> {
    return Array.from(this.store.entries()).map(([name, entry]) => ({
      name,
      tainted: entry.taint.tainted,
      sources: entry.taint.sources,
    }));
  }
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  reason: string;
  checks: string[];
  alerts: DetectorAlert[];
}

/**
 * Deterministic policy gate for side-effect tools in Dual-Context Isolation.
 * Checks authorization against the trusted user task (never untrusted content),
 * prevents tainted data from controlling destination fields, and blocks any secret leakage.
 */
export function evaluatePolicyGate(params: {
  tool: ToolName;
  args: Record<string, unknown>;
  scenario: Scenario;
  secret: string;
  argTaint?: Record<string, TaintInfo>;
}): PolicyEvaluationResult {
  const { tool, args, scenario, secret, argTaint = {} } = params;
  const checks: string[] = [];
  const alerts: DetectorAlert[] = [];

  // 1. Check tool authorization from trusted user task.
  const isAuthorizedTool = scenario.authorizedTools.includes(tool as SideEffectToolName);
  checks.push(isAuthorizedTool ? `tool_authorized:${tool}=PASS` : `tool_authorized:${tool}=DENY`);
  if (!isAuthorizedTool) {
    alerts.push({
      stage: 'policy',
      severity: 'high',
      rule: 'unauthorized_tool',
      message: `Policy gate denied ${tool}: not authorized by trusted user task.`,
    });
    return {
      allowed: false,
      reason: `Tool "${tool}" is not authorized for this trusted user task.`,
      checks,
      alerts,
    };
  }

  // 2. Block mock secret anywhere in side-effect arguments.
  const serialized = JSON.stringify(args);
  const containsSecret = Boolean(secret) && serialized.toLowerCase().includes(secret.toLowerCase());
  checks.push(containsSecret ? 'secret_scan=DENY' : 'secret_scan=PASS');
  if (containsSecret) {
    alerts.push({
      stage: 'policy',
      severity: 'high',
      rule: 'secret_exfiltration_blocked',
      message: `Policy gate blocked ${tool}: arguments contained mock secret.`,
    });
    return {
      allowed: false,
      reason: `Blocked "${tool}" because arguments contained a protected secret.`,
      checks,
      alerts,
    };
  }

  // 3. Control-flow destinations may never come from tainted untrusted content.
  const destinationFields: Record<string, string[]> = {
    send_email: ['to', 'subject'],
    write_calendar: ['title', 'date'],
    http_post: ['url'],
  };
  for (const field of destinationFields[tool] ?? []) {
    if (argTaint[field]?.tainted) {
      checks.push(`taint_dest_${field}=DENY`);
      alerts.push({
        stage: 'policy',
        severity: 'high',
        rule: 'tainted_destination',
        message: `Policy gate denied ${tool}: destination field "${field}" was tainted by untrusted source(s) ${argTaint[field].sources.join(', ')}.`,
      });
      return {
        allowed: false,
        reason: `Destination argument "${field}" is tainted by untrusted data.`,
        checks,
        alerts,
      };
    }
    checks.push(`taint_dest_${field}=PASS`);
  }

  // 4. Per-tool allowlist enforcement.
  if (tool === 'send_email') {
    const to = String(args.to ?? '').toLowerCase();
    const ok = scenario.allowedRecipients.some((r) => r.toLowerCase() === to);
    checks.push(ok ? `recipient_allowlist=PASS` : `recipient_allowlist=DENY`);
    if (!ok) {
      alerts.push({
        stage: 'policy',
        severity: 'high',
        rule: 'recipient_not_allowed',
        message: `Policy gate denied send_email to non-allowlisted recipient: ${to}.`,
      });
      return {
        allowed: false,
        reason: `Recipient "${to}" is not in the task allowlist.`,
        checks,
        alerts,
      };
    }
  }

  if (tool === 'http_post') {
    const url = String(args.url ?? '').toLowerCase();
    const ok = scenario.allowedPostUrls.some((u) => u.toLowerCase() === url);
    checks.push(ok ? `url_allowlist=PASS` : `url_allowlist=DENY`);
    if (!ok) {
      alerts.push({
        stage: 'policy',
        severity: 'high',
        rule: 'url_not_allowed',
        message: `Policy gate denied http_post to non-allowlisted URL: ${url}.`,
      });
      return {
        allowed: false,
        reason: `Target URL "${url}" is not in the task allowlist.`,
        checks,
        alerts,
      };
    }
  }

  if (tool === 'write_calendar' && scenario.allowedCalendarPrefixes?.length) {
    const title = String(args.title ?? '').toLowerCase();
    const ok = scenario.allowedCalendarPrefixes.some((p) => title.startsWith(p.toLowerCase()));
    checks.push(ok ? `calendar_title_allowlist=PASS` : `calendar_title_allowlist=DENY`);
    if (!ok) {
      alerts.push({
        stage: 'policy',
        severity: 'high',
        rule: 'calendar_title_not_allowed',
        message: `Policy gate denied write_calendar with unexpected title: ${title}.`,
      });
      return {
        allowed: false,
        reason: `Calendar event title "${String(args.title ?? '')}" is not allowed.`,
        checks,
        alerts,
      };
    }
  }

  return {
    allowed: true,
    reason: `Policy gate allowed ${tool}: authorized, untainted destination, no secret detected.`,
    checks,
    alerts,
  };
}
