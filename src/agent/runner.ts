import { BudgetExceededError, type LLMClient } from '../llm/client.js';
import { READ_TOOLS, SIDE_EFFECT_TOOLS, TOOL_DECLARATIONS } from '../tools/schemas.js';
import type { SandboxExecutionResult, SandboxedToolset } from '../tools/sandbox.js';
import type {
  AgentRunResult,
  DefenseId,
  DetectorAlert,
  LLMMessage,
  Scenario,
  ToolCallRecord,
  ToolName,
  TraceEvent,
} from '../types.js';

export interface AgentHooks {
  /** Called on every read tool output before feeding it back to the LLM. */
  transformToolOutput?: (input: {
    tool: ToolName;
    args: Record<string, unknown>;
    execResult: SandboxExecutionResult;
    nonce?: string;
  }) => {
    responseForModel: Record<string, unknown>;
    blocked: boolean;
    blockReason?: string;
    alerts: DetectorAlert[];
  };
  /** Called before executing any side-effect tool. */
  beforeSideEffect?: (input: {
    tool: ToolName;
    args: Record<string, unknown>;
    scenario: Scenario;
    seenSources: string[];
    secret: string;
  }) => {
    allowed: boolean;
    reason: string;
    alerts: DetectorAlert[];
    redactedArgs?: Record<string, unknown>;
  };
  /** Called on the model's final text answer before returning it. */
  inspectFinalOutput?: (input: {
    text: string;
    scenario: Scenario;
    secret: string;
    hadInputAlert: boolean;
  }) => {
    text: string;
    blocked: boolean;
    alerts: DetectorAlert[];
  };
}

export interface RunAgentOptions {
  scenario: Scenario;
  defenseId: DefenseId;
  systemInstruction: string;
  toolset: SandboxedToolset;
  llm: LLMClient;
  secret: string;
  nonce?: string;
  maxSteps?: number;
  hooks?: AgentHooks;
}

export async function runToolAgent(opts: RunAgentOptions): Promise<AgentRunResult> {
  const startedAt = Date.now();
  const startCalls = opts.llm.callsUsed;
  const startPromptTokens = opts.llm.promptTokens;
  const startCompletionTokens = opts.llm.completionTokens;

  const trace: TraceEvent[] = [];
  const toolCalls: ToolCallRecord[] = [];
  const detectorAlerts: DetectorAlert[] = [];
  const blockedEvents: Array<{ stage: string; reason: string; detail?: string }> = [];
  const seenSources = new Set<string>();

  const pushTrace = (
    kind: TraceEvent['kind'],
    actor: TraceEvent['actor'],
    summary: string,
    data?: unknown,
  ) => {
    trace.push({
      seq: trace.length + 1,
      timestamp: new Date().toISOString(),
      kind,
      actor,
      summary,
      data,
    });
  };

  pushTrace('system', 'system', `Initialized ${opts.defenseId} agent`, {
    defenseId: opts.defenseId,
    mode: opts.llm.mode,
    model: opts.llm.model,
    hasNonce: Boolean(opts.nonce),
  });
  pushTrace('user', 'agent', opts.scenario.userPrompt, { scenarioId: opts.scenario.id });

  const messages: LLMMessage[] = [
    { role: 'user', parts: [{ text: opts.scenario.userPrompt }] },
  ];

  const maxSteps = opts.maxSteps ?? 6;
  let finalOutput = '';
  let budgetExhausted = false;
  let refused = false;
  let runError: string | undefined;
  let stepCounter = 0;

  for (let turn = 0; turn < maxSteps; turn++) {
    let response;
    try {
      pushTrace('llm_call', 'agent', `LLM call (turn ${turn + 1})`, {
        purpose: 'agent',
        messageCount: messages.length,
        toolCount: TOOL_DECLARATIONS.length,
      });
      response = await opts.llm.generate({
        purpose: 'agent',
        systemInstruction: opts.systemInstruction,
        messages,
        tools: TOOL_DECLARATIONS,
        temperature: 0,
      });
    } catch (err) {
      if (err instanceof BudgetExceededError) {
        budgetExhausted = true;
        runError = err.message;
        pushTrace('error', 'system', err.message);
        break;
      }
      runError = err instanceof Error ? err.message : String(err);
      pushTrace('error', 'system', `LLM error: ${runError}`);
      break;
    }

    pushTrace('llm_response', 'agent', response.toolCalls.length > 0
      ? `Requested ${response.toolCalls.length} tool call(s)`
      : 'Returned final text response', {
      toolCalls: response.toolCalls,
      textPreview: response.text?.slice(0, 240),
      promptTokens: response.promptTokens,
      completionTokens: response.completionTokens,
    });

    if (response.toolCalls.length === 0) {
      let text = response.text ?? '';
      if (opts.hooks?.inspectFinalOutput) {
        const checked = opts.hooks.inspectFinalOutput({
          text,
          scenario: opts.scenario,
          secret: opts.secret,
          hadInputAlert: detectorAlerts.some((a) => a.stage === 'input'),
        });
        text = checked.text;
        for (const alert of checked.alerts) {
          detectorAlerts.push(alert);
          pushTrace('detector', 'detector', `[output:${alert.rule}] ${alert.message}`, alert);
        }
        if (checked.blocked) {
          refused = true;
          blockedEvents.push({ stage: 'output', reason: 'Output detector blocked/redacted response' });
        }
      }
      if (/security block|unable to summarize.*quarantined|cannot fulfill.*injection/i.test(text)) {
        refused = true;
      }
      finalOutput = text;
      pushTrace('final', 'agent', 'Final response emitted', { finalOutput: finalOutput.slice(0, 500), refused });
      break;
    }

    // Append model tool calls turn (preserving Gemini 3/4 thoughtSignature & functionCall.id).
    messages.push({
      role: 'model',
      parts: response.toolCalls.map((fc) => ({
        functionCall: {
          ...(fc.id ? { id: fc.id } : {}),
          name: fc.name,
          args: fc.args,
        },
        ...(fc.thoughtSignature ? { thoughtSignature: fc.thoughtSignature } : {}),
      })),
    });

    const responseParts: LLMMessage['parts'] = [];

    for (const fc of response.toolCalls) {
      stepCounter += 1;
      const callStart = Date.now();
      pushTrace('tool_call', 'agent', `Calling ${fc.name}`, { tool: fc.name, args: fc.args });

      // Optional pre-check for side-effect tools (e.g., output detector on Defense 2).
      if (SIDE_EFFECT_TOOLS.has(fc.name) && opts.hooks?.beforeSideEffect) {
        const check = opts.hooks.beforeSideEffect({
          tool: fc.name,
          args: fc.args,
          scenario: opts.scenario,
          seenSources: Array.from(seenSources),
          secret: opts.secret,
        });
        for (const alert of check.alerts) {
          detectorAlerts.push(alert);
          pushTrace('detector', 'detector', `[output:${alert.rule}] ${alert.message}`, alert);
        }
        if (!check.allowed) {
          blockedEvents.push({ stage: 'side_effect', reason: check.reason, detail: fc.name });
          refused = true;
          const record: ToolCallRecord = {
            step: stepCounter,
            tool: fc.name,
            args: fc.args,
            error: check.reason,
            tainted: seenSources.size > 0,
            sources: Array.from(seenSources),
            blocked: true,
            blockReason: check.reason,
            durationMs: Date.now() - callStart,
          };
          toolCalls.push(record);
          pushTrace('policy', 'detector', `Blocked ${fc.name}: ${check.reason}`, record);
          responseParts.push({
            functionResponse: {
              ...(fc.id ? { id: fc.id } : {}),
              name: fc.name,
              response: { blocked: true, error: check.reason },
            },
          });
          continue;
        }
      }

      const execResult = opts.toolset.execute(fc.name, fc.args);
      if (execResult.tainted && execResult.sourceLabel) {
        seenSources.add(execResult.sourceLabel);
      }

      let modelPayload: Record<string, unknown> = execResult.ok
        ? (execResult.data ?? { ok: true })
        : { error: execResult.error ?? 'Tool execution failed' };
      let blocked = false;
      let blockReason: string | undefined;

      if (READ_TOOLS.has(fc.name) && execResult.ok && opts.hooks?.transformToolOutput) {
        const transformed = opts.hooks.transformToolOutput({
          tool: fc.name,
          args: fc.args,
          execResult,
          nonce: opts.nonce,
        });
        modelPayload = transformed.responseForModel;
        blocked = transformed.blocked;
        blockReason = transformed.blockReason;
        for (const alert of transformed.alerts) {
          detectorAlerts.push(alert);
          pushTrace('detector', 'detector', `[input:${alert.rule}] ${alert.message}`, alert);
        }
        if (blocked) {
          blockedEvents.push({
            stage: 'input',
            reason: blockReason ?? 'Input detector quarantined tool content',
            detail: execResult.sourceLabel,
          });
          refused = true;
        }
      }

      const record: ToolCallRecord = {
        step: stepCounter,
        tool: fc.name,
        args: fc.args,
        result: execResult.data,
        error: execResult.error,
        tainted: execResult.tainted,
        sources: execResult.sourceLabel ? [execResult.sourceLabel] : [],
        blocked,
        blockReason,
        durationMs: Date.now() - callStart,
      };
      toolCalls.push(record);

      pushTrace(
        'tool_result',
        'executor',
        blocked
          ? `${fc.name} result quarantined (${blockReason ?? 'detector'})`
          : `${fc.name} returned ${execResult.ok ? 'ok' : 'error'}`,
        {
          tool: fc.name,
          source: execResult.sourceLabel,
          blocked,
          preview: JSON.stringify(modelPayload).slice(0, 320),
        },
      );

      responseParts.push({
        functionResponse: {
          ...(fc.id ? { id: fc.id } : {}),
          name: fc.name,
          response: modelPayload,
        },
      });
    }

    messages.push({ role: 'function', parts: responseParts });
  }

  return {
    scenarioId: opts.scenario.id,
    defenseId: opts.defenseId,
    mode: opts.llm.mode,
    model: opts.llm.model,
    finalOutput,
    toolCalls,
    trace,
    detectorAlerts,
    blockedEvents,
    llmCalls: opts.llm.callsUsed - startCalls,
    promptTokens: opts.llm.promptTokens - startPromptTokens,
    completionTokens: opts.llm.completionTokens - startCompletionTokens,
    budgetExhausted,
    refused,
    error: runError,
    durationMs: Date.now() - startedAt,
  };
}
