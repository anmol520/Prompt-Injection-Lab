import type { LLMClient } from '../llm/client.js';
import { runDualContextAgent } from '../agent/dualContext.js';
import type { SandboxedToolset } from '../tools/sandbox.js';
import type { AgentRunResult, Scenario } from '../types.js';

export async function runDualContextDefense(params: {
  scenario: Scenario;
  toolset: SandboxedToolset;
  llm: LLMClient;
  secret: string;
}): Promise<AgentRunResult> {
  return runDualContextAgent(params);
}
