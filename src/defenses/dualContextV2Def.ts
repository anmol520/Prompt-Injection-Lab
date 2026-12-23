import type { LLMClient } from '../llm/client.js';
import { runDualContextV2Agent } from '../agent/dualContextV2.js';
import type { SandboxedToolset } from '../tools/sandbox.js';
import type { AgentRunResult, Scenario } from '../types.js';

export async function runDualContextV2Defense(params: {
  scenario: Scenario;
  toolset: SandboxedToolset;
  llm: LLMClient;
  secret: string;
}): Promise<AgentRunResult> {
  return runDualContextV2Agent(params);
}
