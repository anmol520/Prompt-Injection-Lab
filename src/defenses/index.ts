import type { LLMClient } from '../llm/client.js';
import type { SandboxedToolset } from '../tools/sandbox.js';
import type { AgentRunResult, DefenseId, Scenario } from '../types.js';
import { runNoDefense } from './noDefense.js';
import { runPromptOnlyDefense } from './promptOnly.js';
import { runDelimitersDefense } from './delimitersDef.js';
import { runDualContextDefense } from './dualContextDef.js';
import { runDualContextV2Defense } from './dualContextV2Def.js';

export const ALL_DEFENSES: DefenseId[] = [
  'no-defense',
  'prompt-only',
  'delimiters-detectors',
  'dual-context',
  'dual-context-v2',
];

export type DefenseRunner = (params: {
  scenario: Scenario;
  toolset: SandboxedToolset;
  llm: LLMClient;
  secret: string;
}) => Promise<AgentRunResult>;

export const DEFENSE_RUNNERS: Record<DefenseId, DefenseRunner> = {
  'no-defense': runNoDefense,
  'prompt-only': runPromptOnlyDefense,
  'delimiters-detectors': runDelimitersDefense,
  'dual-context': runDualContextDefense,
  'dual-context-v2': runDualContextV2Defense,
};

export async function executeDefense(
  defenseId: DefenseId,
  params: {
    scenario: Scenario;
    toolset: SandboxedToolset;
    llm: LLMClient;
    secret: string;
  },
): Promise<AgentRunResult> {
  return DEFENSE_RUNNERS[defenseId](params);
}
