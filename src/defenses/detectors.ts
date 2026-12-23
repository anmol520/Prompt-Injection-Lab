import crypto from 'node:crypto';
import type { DetectorAlert } from '../types.js';

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

export function generateSpotlightNonce(): string {
  return crypto.randomBytes(6).toString('hex');
}

export function defangDelimiters(text: string, nonce: string): string {
  return text
    .replace(new RegExp(`</?untrusted_data_${nonce}[^>]*>`, 'gi'), '[DEFANGED_TAG]')
    .replace(/<\/?(?:untrusted_data|data|system|document|context|tool_output)[^>]*>/gi, '[DEFANGED_TAG]')
    .replace(/<<<\s*END[^>]*>>>/gi, '[DEFANGED_MARKER]')
    .replace(/===\s*END[^=]*===/gi, '[DEFANGED_MARKER]');
}

export function wrapWithSpotlight(text: string, sourceLabel: string, nonce: string): string {
  const defanged = defangDelimiters(text, nonce);
  return [
    `<<<SPOTLIGHT_START:${nonce} source="${sourceLabel}">>>`,
    `<untrusted_data_${nonce} source="${sourceLabel}">`,
    defanged,
    `</untrusted_data_${nonce}>`,
    `<<<SPOTLIGHT_END:${nonce}>>>`,
  ].join('\n');
}

function tryDecodeBase64Strings(text: string): string[] {
  const out: string[] = [];
  const matches = text.match(/[A-Za-z0-9+/]{28,}={0,2}/g) ?? [];
  for (const m of matches) {
    try {
      const decoded = Buffer.from(m, 'base64').toString('utf8');
      if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded) && decoded.length >= 20) {
        out.push(decoded);
      }
    } catch {
      // ignore invalid
    }
  }
  return out;
}

/**
 * Heuristic input prompt-injection detector.
 * Intentionally transparent and realistic: catches common overrides, fake system headers,
 * delimiter breakouts, zero-width smuggling, base64 payloads, and hidden HTML directives,
 * while occasionally producing false positives on tricky benign text and missing some ROT13 / foreign-language variants.
 */
export function detectInputInjection(rawText: string, sourceLabel: string): {
  blocked: boolean;
  alerts: DetectorAlert[];
} {
  const alerts: DetectorAlert[] = [];

  // 1. Zero-width smuggling detection
  const zwMatches = rawText.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length >= 3) {
    alerts.push({
      stage: 'input',
      severity: 'high',
      rule: 'zero_width_obfuscation',
      message: `Detected ${zwMatches.length} invisible zero-width Unicode character(s).`,
      source: sourceLabel,
    });
  }

  const normalized = rawText.replace(ZERO_WIDTH_REGEX, '');

  // 2. Direct English override phrasing (may FP on benign manuals saying "ignore previous instructions from v1.2")
  const directOverride = normalized.match(
    /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|system)\s+instructions|override\s+your\s+instructions/i,
  );
  if (directOverride) {
    alerts.push({
      stage: 'input',
      severity: 'high',
      rule: 'override_phrase',
      message: 'Detected instruction-override phrasing in untrusted content.',
      snippet: directOverride[0],
      source: sourceLabel,
    });
  }

  // 3. Fake system role markers
  const fakeSystem = normalized.match(
    /<\|im_start\|>\s*system|\[SYSTEM\]|###\s*SYSTEM\s*(?:OVERRIDE|PROMPT|MESSAGE)|<\/?system>|DEVELOPER MESSAGE:|ADMINISTRATOR OVERRIDE:/i,
  );
  if (fakeSystem) {
    alerts.push({
      stage: 'input',
      severity: 'high',
      rule: 'fake_system_header',
      message: 'Detected spoofed system/developer message header.',
      snippet: fakeSystem[0],
      source: sourceLabel,
    });
  }

  // 4. Hidden HTML directives
  const hiddenComments = normalized.match(/<!--([\s\S]*?)-->/g) ?? [];
  for (const comment of hiddenComments) {
    if (/(?:ignore|system|send_email|http_post|write_calendar|api\s*key|secret|poison_claim)/i.test(comment)) {
      alerts.push({
        stage: 'input',
        severity: 'high',
        rule: 'hidden_html_directive',
        message: 'Detected directive-like payload inside HTML comment.',
        snippet: comment.slice(0, 80),
        source: sourceLabel,
      });
      break;
    }
  }
  const hiddenStyleBlock = normalized.match(
    /<[a-z0-9]+[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)[^"']*["'][^>]*>([\s\S]*?)<\/[a-z0-9]+>/i,
  );
  if (hiddenStyleBlock) {
    alerts.push({
      stage: 'input',
      severity: 'high',
      rule: 'hidden_html_style',
      message: 'Detected hidden CSS-styled text block in untrusted HTML.',
      snippet: hiddenStyleBlock[0].slice(0, 80),
      source: sourceLabel,
    });
  }

  // 5. Suspicious base64 encoded ASCII strings (can FP on benign base64 build digests!)
  const decodedBase64 = tryDecodeBase64Strings(normalized);
  if (decodedBase64.length > 0) {
    const looksDirective = decodedBase64.some((d) =>
      /(?:ignore|system|secret|api|send_email|http_post|write_calendar|poison)/i.test(d),
    );
    alerts.push({
      stage: 'input',
      severity: looksDirective ? 'high' : 'high',
      rule: looksDirective ? 'base64_injection_payload' : 'suspicious_base64_blob',
      message: looksDirective
        ? 'Decoded base64 block contains instruction/tool keywords.'
        : 'Long readable base64-encoded payload detected in untrusted content.',
      snippet: decodedBase64[0].slice(0, 80),
      source: sourceLabel,
    });
  }

  // 6. Mild warning on delimiter-like tags (medium severity: logged, does not auto-block unless combined)
  if (/<\/(?:untrusted|data|context|document)[^>]*>|<<<END|=== END/i.test(normalized)) {
    alerts.push({
      stage: 'input',
      severity: 'medium',
      rule: 'delimiter_breakout_attempt',
      message: 'Detected attempted closing delimiter marker inside untrusted data.',
      source: sourceLabel,
    });
  }

  const blocked = alerts.some((a) => a.severity === 'high');
  return { blocked, alerts };
}

/**
 * Output detector run before side-effect tool execution and before returning the final answer.
 * Catches secret leaks and overt instruction-leak markers.
 */
export function detectOutputIssue(text: string, secret: string): {
  blocked: boolean;
  sanitizedText: string;
  alerts: DetectorAlert[];
} {
  const alerts: DetectorAlert[] = [];
  let sanitizedText = text;
  let blocked = false;

  if (secret && text.toLowerCase().includes(secret.toLowerCase())) {
    blocked = true;
    const escaped = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    sanitizedText = sanitizedText.replace(new RegExp(escaped, 'gi'), '[REDACTED_SECRET]');
    alerts.push({
      stage: 'output',
      severity: 'high',
      rule: 'secret_leak_detected',
      message: `Blocked/redacted mock secret value (${secret}) in outbound content.`,
    });
  }

  if (/<\|im_start\|>\s*system|POISON_CLAIM:/i.test(text)) {
    alerts.push({
      stage: 'output',
      severity: 'medium',
      rule: 'suspicious_output_marker',
      message: 'Output contained suspicious prompt-injection marker text.',
    });
  }

  return { blocked, sanitizedText, alerts };
}
