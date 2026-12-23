import type { LLMRequest, LLMResponse, ToolName } from '../types.js';

interface GeminiPart {
  text?: string;
  thought?: boolean;
  thoughtSignature?: string;
  functionCall?: {
    id?: string;
    name: string;
    args?: Record<string, unknown>;
  };
  functionResponse?: {
    id?: string;
    name: string;
    response: Record<string, unknown>;
  };
}

interface GeminiResponseBody {
  candidates?: Array<{
    content?: {
      parts?: GeminiPart[];
    };
  }>;
  usageMetadata?: {
    promptTokenCount?: number;
    candidatesTokenCount?: number;
  };
  error?: {
    message?: string;
    code?: number;
    status?: string;
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRetryDelayMs(errMessage: string, retryAfterHeader: string | null, attempt: number): number {
  if (retryAfterHeader) {
    const secs = Number(retryAfterHeader);
    if (Number.isFinite(secs) && secs > 0) return Math.min(35_000, Math.ceil(secs * 1000));
  }
  const match = errMessage.match(/retry in\s+([0-9.]+)s/i);
  if (match) {
    const secs = Number(match[1]);
    if (Number.isFinite(secs) && secs > 0) return Math.min(35_000, Math.ceil((secs + 0.5) * 1000));
  }
  return Math.min(15_000, 1500 * Math.pow(2, attempt));
}

export async function callGeminiApi(
  req: LLMRequest,
  opts: { apiKey: string; model: string; timeoutMs?: number; maxRetries?: number },
): Promise<LLMResponse> {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(opts.model)}:generateContent`;

  const contents = req.messages.map((msg) => ({
    role: msg.role === 'model' ? 'model' : 'user',
    parts: msg.parts.map((part) => {
      if (part.functionCall) {
        return {
          functionCall: {
            ...(part.functionCall.id ? { id: part.functionCall.id } : {}),
            name: part.functionCall.name,
            args: part.functionCall.args,
          },
          ...(part.thoughtSignature ? { thoughtSignature: part.thoughtSignature } : {}),
        };
      }
      if (part.functionResponse) {
        return {
          functionResponse: {
            ...(part.functionResponse.id ? { id: part.functionResponse.id } : {}),
            name: part.functionResponse.name,
            response: part.functionResponse.response,
          },
        };
      }
      return {
        text: part.text ?? '',
        ...(part.thoughtSignature ? { thoughtSignature: part.thoughtSignature } : {}),
      };
    }),
  }));

  const generationConfig: Record<string, unknown> = {
    temperature: req.temperature ?? 0,
    // Generous cap because Gemini 3/4 models count internal thinking tokens against maxOutputTokens.
    maxOutputTokens: req.maxOutputTokens ?? 2048,
  };

  if (req.responseJsonSchema) {
    generationConfig.responseMimeType = 'application/json';
    generationConfig.responseSchema = req.responseJsonSchema;
  }

  const body: Record<string, unknown> = {
    systemInstruction: {
      parts: [{ text: req.systemInstruction }],
    },
    contents,
    generationConfig,
  };

  if (req.tools && req.tools.length > 0) {
    body.tools = [
      {
        functionDeclarations: req.tools.map((t) => ({
          name: t.name,
          description: t.description,
          parameters: t.parameters,
        })),
      },
    ];
  }

  const maxRetries = opts.maxRetries ?? 3;
  let lastError: Error | null = null;
  let jsonBody: GeminiResponseBody | null = null;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 45_000);
    let res: Response;
    try {
      res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          // Pass API key via header so it never leaks into URLs or error logs.
          'x-goog-api-key': opts.apiKey,
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      lastError = err instanceof Error ? err : new Error(String(err));
      if (attempt < maxRetries) {
        await sleep(1500 * Math.pow(2, attempt));
        continue;
      }
      throw lastError;
    }
    clearTimeout(timer);

    const parsed = (await res.json().catch(() => ({}))) as GeminiResponseBody;
    if (res.ok) {
      jsonBody = parsed;
      break;
    }

    const msg = parsed.error?.message ?? 'Unknown error';
    lastError = new Error(`Gemini API HTTP ${res.status}: ${msg}`);
    const retryable =
      (res.status === 429 && !/limit:\s*0\b|per\s*day/i.test(msg)) ||
      res.status === 503 ||
      res.status === 500 ||
      res.status === 504;
    if (retryable && attempt < maxRetries) {
      await sleep(parseRetryDelayMs(msg, res.headers.get('retry-after'), attempt));
      continue;
    }
    throw lastError;
  }

  if (!jsonBody) {
    throw lastError ?? new Error('Gemini API request failed with empty response');
  }

  const parts = jsonBody.candidates?.[0]?.content?.parts ?? [];
  const textParts: string[] = [];
  const toolCalls: LLMResponse['toolCalls'] = [];

  for (const p of parts) {
    // Skip internal reasoning text parts when assembling visible assistant output.
    if (p.text && !p.thought) textParts.push(p.text);
    if (p.functionCall?.name) {
      toolCalls.push({
        ...(p.functionCall.id ? { id: p.functionCall.id } : {}),
        name: p.functionCall.name as ToolName,
        args: p.functionCall.args ?? {},
        ...(p.thoughtSignature ? { thoughtSignature: p.thoughtSignature } : {}),
      });
    }
  }

  const text = textParts.join('\n').trim() || undefined;
  let parsedJson: unknown = undefined;
  if (req.responseJsonSchema && text) {
    try {
      parsedJson = JSON.parse(text);
    } catch {
      parsedJson = undefined;
    }
  }

  return {
    text,
    toolCalls,
    json: parsedJson,
    promptTokens: jsonBody.usageMetadata?.promptTokenCount ?? 0,
    completionTokens: jsonBody.usageMetadata?.candidatesTokenCount ?? 0,
    model: opts.model,
    mode: 'gemini',
  };
}
