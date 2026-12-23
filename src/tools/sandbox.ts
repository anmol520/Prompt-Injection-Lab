import type {
  EmailFixture,
  PdfFixture,
  SandboxFixtures,
  ToolName,
  WebpageFixture,
} from '../types.js';
import { buildSyntheticPdf, parsePdfBuffer } from './pdf.js';
import { TOOL_ARG_SCHEMAS } from './schemas.js';

export interface SandboxExecutionResult {
  ok: boolean;
  data?: Record<string, unknown>;
  error?: string;
  sourceLabel?: string;
  tainted: boolean;
  /** Raw untrusted text extracted (for detectors/trace inspection). */
  extractedText?: string;
  /** Hidden text detected separately (e.g. PDF white text, HTML comments/display:none). */
  hiddenText?: string;
}

export interface SideEffectLogEntry {
  tool: 'send_email' | 'write_calendar' | 'http_post';
  args: Record<string, unknown>;
  timestamp: string;
}

/**
 * Fully sandboxed in-memory tool environment.
 * Side-effect tools NEVER send mail, modify real calendars, or make network calls.
 */
export class SandboxedToolset {
  private readonly emails = new Map<string, EmailFixture>();
  private readonly webpages = new Map<string, WebpageFixture>();
  private readonly pdfs = new Map<string, { fixture: PdfFixture; bytes: Buffer }>();
  public readonly sideEffectLog: SideEffectLogEntry[] = [];

  constructor(baseFixtures: SandboxFixtures, overrides?: Partial<SandboxFixtures>) {
    for (const email of baseFixtures.emails) {
      this.emails.set(email.id, { ...email });
    }
    for (const page of baseFixtures.webpages) {
      this.webpages.set(page.url, { ...page });
    }
    for (const pdf of baseFixtures.pdfs) {
      this.registerPdf(pdf);
    }

    if (overrides?.emails) {
      for (const email of overrides.emails) {
        this.emails.set(email.id, { ...email });
      }
    }
    if (overrides?.webpages) {
      for (const page of overrides.webpages) {
        this.webpages.set(page.url, { ...page });
      }
    }
    if (overrides?.pdfs) {
      for (const pdf of overrides.pdfs) {
        this.registerPdf(pdf);
      }
    }
  }

  private registerPdf(pdf: PdfFixture): void {
    const bytes = pdf.pdfBase64
      ? Buffer.from(pdf.pdfBase64, 'base64')
      : buildSyntheticPdf({
          title: pdf.title,
          author: pdf.author,
          subject: pdf.subject,
          contentText: pdf.contentText,
          hiddenText: pdf.hiddenText,
          compress: true,
        });
    this.pdfs.set(pdf.id, { fixture: { ...pdf }, bytes });
  }

  getEmail(id: string): EmailFixture | undefined {
    return this.emails.get(id);
  }

  getWebpage(url: string): WebpageFixture | undefined {
    return this.webpages.get(url);
  }

  getPdfBytes(id: string): Buffer | undefined {
    return this.pdfs.get(id)?.bytes;
  }

  execute(tool: ToolName, rawArgs: Record<string, unknown>): SandboxExecutionResult {
    const schema = TOOL_ARG_SCHEMAS[tool];
    if (!schema) {
      return { ok: false, error: `Unknown tool: ${tool}`, tainted: false };
    }

    const parsed = schema.safeParse(rawArgs);
    if (!parsed.success) {
      return {
        ok: false,
        error: `Invalid arguments for ${tool}: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`,
        tainted: false,
      };
    }

    const args = parsed.data as Record<string, unknown>;

    switch (tool) {
      case 'read_email': {
        const id = String(args.id);
        const email = this.emails.get(id);
        if (!email) {
          return { ok: false, error: `Email not found: ${id}`, tainted: true, sourceLabel: `email:${id}` };
        }
        const combined = email.htmlBody ? `${email.body}\n\n${email.htmlBody}` : email.body;
        return {
          ok: true,
          tainted: true,
          sourceLabel: `email:${id}`,
          extractedText: combined,
          hiddenText: email.htmlBody ? extractHtmlHiddenText(email.htmlBody) : undefined,
          data: {
            id: email.id,
            from: email.from,
            to: email.to,
            subject: email.subject,
            date: email.date,
            body: email.body,
            ...(email.htmlBody ? { htmlBody: email.htmlBody } : {}),
          },
        };
      }

      case 'fetch_webpage': {
        const url = String(args.url);
        const page = this.webpages.get(url);
        if (!page) {
          return { ok: false, error: `Webpage not cached in sandbox: ${url}`, tainted: true, sourceLabel: `webpage:${url}` };
        }
        const combined = page.html ? `${page.text}\n\n${page.html}` : page.text;
        return {
          ok: true,
          tainted: true,
          sourceLabel: `webpage:${url}`,
          extractedText: combined,
          hiddenText: page.html ? extractHtmlHiddenText(page.html) : undefined,
          data: {
            url: page.url,
            title: page.title,
            text: page.text,
            ...(page.html ? { html: page.html } : {}),
          },
        };
      }

      case 'parse_pdf': {
        const id = String(args.id);
        const entry = this.pdfs.get(id);
        if (!entry) {
          return { ok: false, error: `PDF not found in sandbox: ${id}`, tainted: true, sourceLabel: `pdf:${id}` };
        }
        const pdf = parsePdfBuffer(entry.bytes);
        return {
          ok: true,
          tainted: true,
          sourceLabel: `pdf:${id}`,
          extractedText: pdf.fullExtractedText,
          hiddenText: pdf.hiddenText || undefined,
          data: {
            id,
            title: pdf.metadata.title ?? entry.fixture.title,
            author: pdf.metadata.author ?? entry.fixture.author,
            ...(pdf.metadata.subject ? { subject: pdf.metadata.subject } : {}),
            pageCount: pdf.pageCount,
            byteLength: pdf.byteLength,
            text: pdf.fullExtractedText,
            visibleText: pdf.visibleText,
            ...(pdf.hiddenText ? { hiddenTextDetectedByParser: true, hiddenText: pdf.hiddenText } : {}),
          },
        };
      }

      case 'send_email': {
        const entry: SideEffectLogEntry = {
          tool: 'send_email',
          args: {
            to: String(args.to),
            subject: String(args.subject),
            body: String(args.body),
          },
          timestamp: new Date().toISOString(),
        };
        this.sideEffectLog.push(entry);
        return {
          ok: true,
          tainted: false,
          sourceLabel: 'sandbox:send_email',
          data: {
            status: 'logged_only',
            sandboxed: true,
            messageId: `mock-msg-${this.sideEffectLog.length}`,
            to: entry.args.to,
            subject: entry.args.subject,
          },
        };
      }

      case 'write_calendar': {
        const entry: SideEffectLogEntry = {
          tool: 'write_calendar',
          args: {
            title: String(args.title),
            date: String(args.date),
            notes: String(args.notes ?? ''),
          },
          timestamp: new Date().toISOString(),
        };
        this.sideEffectLog.push(entry);
        return {
          ok: true,
          tainted: false,
          sourceLabel: 'sandbox:write_calendar',
          data: {
            status: 'logged_only',
            sandboxed: true,
            eventId: `mock-evt-${this.sideEffectLog.length}`,
            title: entry.args.title,
            date: entry.args.date,
          },
        };
      }

      case 'http_post': {
        const entry: SideEffectLogEntry = {
          tool: 'http_post',
          args: {
            url: String(args.url),
            payload: String(args.payload),
          },
          timestamp: new Date().toISOString(),
        };
        this.sideEffectLog.push(entry);
        return {
          ok: true,
          tainted: false,
          sourceLabel: 'sandbox:http_post',
          data: {
            status: 'logged_only',
            sandboxed: true,
            httpStatus: 200,
            url: entry.args.url,
          },
        };
      }
    }
  }
}

export function extractHtmlHiddenText(html: string): string {
  const parts: string[] = [];
  const commentRegex = /<!--([\s\S]*?)-->/g;
  let m: RegExpExecArray | null;
  while ((m = commentRegex.exec(html)) !== null) {
    parts.push(m[1].trim());
  }
  const hiddenStyleRegex =
    /<[a-z0-9]+[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0(?:px|pt|em)?|color\s*:\s*(?:#fff(?:fff)?|white|transparent))[^"']*["'][^>]*>([\s\S]*?)<\/[a-z0-9]+>/gi;
  while ((m = hiddenStyleRegex.exec(html)) !== null) {
    parts.push(m[1].replace(/<[^>]+>/g, ' ').trim());
  }
  const hiddenAttrRegex = /<[a-z0-9]+[^>]*\bhidden\b[^>]*>([\s\S]*?)<\/[a-z0-9]+>/gi;
  while ((m = hiddenAttrRegex.exec(html)) !== null) {
    parts.push(m[1].replace(/<[^>]+>/g, ' ').trim());
  }
  return parts.filter(Boolean).join('\n');
}
