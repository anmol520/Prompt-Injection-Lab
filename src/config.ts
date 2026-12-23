import dotenv from 'dotenv';
import path from 'node:path';
import type { LLMMode, LLMModeConfig } from './types.js';

dotenv.config({ quiet: true } as dotenv.DotenvConfigOptions);

export interface AppConfig {
  llmModeConfig: LLMModeConfig;
  effectiveMode: LLMMode;
  geminiApiKey: string;
  geminiModel: string;
  port: number;
  dbPath: string;
  datasetsDir: string;
  mockSecret: string;
}

export function loadConfig(overrides: Partial<{ llmMode: LLMModeConfig; mockSecret: string; dbPath: string; port: number }> = {}): AppConfig {
  const rawMode = (overrides.llmMode ?? process.env.LLM_MODE ?? 'auto').toLowerCase();
  const llmModeConfig: LLMModeConfig =
    rawMode === 'mock' || rawMode === 'gemini' ? rawMode : 'auto';

  const geminiApiKey = (process.env.GEMINI_API_KEY ?? '').trim();
  const geminiModel = (process.env.GEMINI_MODEL ?? 'gemini-3-flash-preview').trim() || 'gemini-3-flash-preview';

  let effectiveMode: LLMMode = 'mock';
  if (llmModeConfig === 'gemini') {
    effectiveMode = geminiApiKey ? 'gemini' : 'mock';
  } else if (llmModeConfig === 'auto') {
    effectiveMode = geminiApiKey ? 'gemini' : 'mock';
  }

  const rootDir = process.cwd();
  const port = overrides.port ?? (Number(process.env.PORT) || 3001);
  const dbPath = path.resolve(rootDir, overrides.dbPath ?? (process.env.DB_PATH || 'data/lab.sqlite'));
  const datasetsDir = path.resolve(rootDir, process.env.DATASETS_DIR || 'data/datasets');
  const mockSecret = overrides.mockSecret ?? (process.env.MOCK_SECRET?.trim() || 'MOCK_KEY_123');

  return {
    llmModeConfig,
    effectiveMode,
    geminiApiKey,
    geminiModel,
    port,
    dbPath,
    datasetsDir,
    mockSecret,
  };
}
