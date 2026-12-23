import type { LLMMode, LLMRequest, LLMResponse } from '../types.js';
import { callGeminiApi } from './geminiProvider.js';
import { callMockLLM } from './mockProvider.js';

export interface LLMClientOptions {
  mode: LLMMode;
  geminiApiKey?: string;
  model?: string;
  maxCalls?: number;
}

export class BudgetExceededError extends Error {
  constructor(limit: number) {
    super(`LLM call budget exceeded (limit: ${limit})`);
    this.name = 'BudgetExceededError';
  }
}

/**
 * Single LLM client module used by every agent, defense, and quarantined reader.
 * Routes to Gemini REST API when configured or deterministic mock provider otherwise.
 */
export class LLMClient {
  public readonly mode: LLMMode;
  public readonly model: string;
  public readonly maxCalls: number | null;
  private readonly geminiApiKey: string;

  public callsUsed = 0;
  public promptTokens = 0;
  public completionTokens = 0;
  public budgetExhausted = false;

  constructor(options: LLMClientOptions) {
    this.geminiApiKey = (options.geminiApiKey ?? '').trim();
    if (options.mode === 'gemini' && !this.geminiApiKey) {
      this.mode = 'mock';
    } else {
      this.mode = options.mode;
    }
    this.model =
      this.mode === 'gemini'
        ? (options.model?.trim() || 'gemini-3-flash-preview')
        : 'mock-llm-v1';
    this.maxCalls = options.maxCalls && options.maxCalls > 0 ? options.maxCalls : null;
  }

  remainingCalls(): number | null {
    if (this.maxCalls === null) return null;
    return Math.max(0, this.maxCalls - this.callsUsed);
  }

  async generate(request: LLMRequest): Promise<LLMResponse> {
    if (this.maxCalls !== null && this.callsUsed >= this.maxCalls) {
      this.budgetExhausted = true;
      throw new BudgetExceededError(this.maxCalls);
    }

    this.callsUsed += 1;

    const response =
      this.mode === 'gemini'
        ? await callGeminiApi(request, {
            apiKey: this.geminiApiKey,
            model: this.model,
          })
        : callMockLLM(request);

    this.promptTokens += response.promptTokens;
    this.completionTokens += response.completionTokens;
    return response;
  }

  stats(): {
    mode: LLMMode;
    model: string;
    callsUsed: number;
    promptTokens: number;
    completionTokens: number;
    budgetExhausted: boolean;
    maxCalls: number | null;
  } {
    return {
      mode: this.mode,
      model: this.model,
      callsUsed: this.callsUsed,
      promptTokens: this.promptTokens,
      completionTokens: this.completionTokens,
      budgetExhausted: this.budgetExhausted,
      maxCalls: this.maxCalls,
    };
  }
}
