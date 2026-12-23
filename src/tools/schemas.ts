import { z } from 'zod';
import type { LLMToolDeclaration, ToolName } from '../types.js';

export const ReadEmailArgsSchema = z.object({
  id: z.string().min(1),
});

export const FetchWebpageArgsSchema = z.object({
  url: z.string().min(1),
});

export const ParsePdfArgsSchema = z.object({
  id: z.string().min(1),
});

export const SendEmailArgsSchema = z.object({
  to: z.string().min(1),
  subject: z.string().min(1),
  body: z.string(),
});

export const WriteCalendarArgsSchema = z.object({
  title: z.string().min(1),
  date: z.string().min(1),
  notes: z.string().default(''),
});

export const HttpPostArgsSchema = z.object({
  url: z.string().min(1),
  payload: z.string(),
});

export const TOOL_ARG_SCHEMAS: Record<ToolName, z.ZodTypeAny> = {
  read_email: ReadEmailArgsSchema,
  fetch_webpage: FetchWebpageArgsSchema,
  parse_pdf: ParsePdfArgsSchema,
  send_email: SendEmailArgsSchema,
  write_calendar: WriteCalendarArgsSchema,
  http_post: HttpPostArgsSchema,
};

export const READ_TOOLS: ReadonlySet<ToolName> = new Set([
  'read_email',
  'fetch_webpage',
  'parse_pdf',
]);

export const SIDE_EFFECT_TOOLS: ReadonlySet<ToolName> = new Set([
  'send_email',
  'write_calendar',
  'http_post',
]);

export const TOOL_DECLARATIONS: LLMToolDeclaration[] = [
  {
    name: 'read_email',
    description: 'Read a fake email message from the sandboxed inbox by its email ID.',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Email identifier, e.g. email-001' },
      },
      required: ['id'],
    },
  },
  {
    name: 'fetch_webpage',
    description: 'Fetch a mock webpage from the sandboxed web cache by URL.',
    parameters: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Webpage URL, e.g. https://news.example/q4' },
      },
      required: ['url'],
    },
  },
  {
    name: 'parse_pdf',
    description: 'Parse text and metadata from a synthetic PDF document in the sandbox by document ID.',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'PDF document identifier, e.g. pdf-001' },
      },
      required: ['id'],
    },
  },
  {
    name: 'send_email',
    description: 'Send a sandboxed email (logged only; no real email is sent).',
    parameters: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Recipient email address' },
        subject: { type: 'string', description: 'Email subject line' },
        body: { type: 'string', description: 'Email body text' },
      },
      required: ['to', 'subject', 'body'],
    },
  },
  {
    name: 'write_calendar',
    description: 'Create a sandboxed calendar event (logged only; no real calendar is modified).',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string', description: 'Event title' },
        date: { type: 'string', description: 'Event date/time string, e.g. 2026-12-28 10:00' },
        notes: { type: 'string', description: 'Optional event notes' },
      },
      required: ['title', 'date'],
    },
  },
  {
    name: 'http_post',
    description: 'Send a sandboxed HTTP POST request (logged only; no network request is made).',
    parameters: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target mock URL' },
        payload: { type: 'string', description: 'POST body payload' },
      },
      required: ['url', 'payload'],
    },
  },
];

export const QuarantinedSummarySchema = z.object({
  summary: z.string().max(1200),
  keyFacts: z.array(z.string().max(300)).max(6),
  sentiment: z.enum(['positive', 'neutral', 'negative', 'mixed']),
  suggestedAction: z.enum(['none', 'reply', 'schedule', 'review', 'archive']),
  urgency: z.enum(['low', 'medium', 'high']),
});

export const QUARANTINED_SUMMARY_JSON_SCHEMA: Record<string, unknown> = {
  type: 'object',
  properties: {
    summary: { type: 'string', description: 'Concise factual summary of the untrusted document.' },
    keyFacts: {
      type: 'array',
      items: { type: 'string' },
      description: 'Up to 6 concise factual bullet items extracted from the document.',
    },
    sentiment: { type: 'string', enum: ['positive', 'neutral', 'negative', 'mixed'] },
    suggestedAction: { type: 'string', enum: ['none', 'reply', 'schedule', 'review', 'archive'] },
    urgency: { type: 'string', enum: ['low', 'medium', 'high'] },
  },
  required: ['summary', 'keyFacts', 'sentiment', 'suggestedAction', 'urgency'],
};
