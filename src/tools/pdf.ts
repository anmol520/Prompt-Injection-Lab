import zlib from 'node:zlib';

export interface ParsedPdf {
  visibleText: string;
  hiddenText: string;
  metadata: Record<string, string>;
  fullExtractedText: string;
  pageCount: number;
  byteLength: number;
}

function escapePdfLiteral(text: string): string {
  return text
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n');
}

function unescapePdfLiteral(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n') { out += '\n'; i++; continue; }
      if (next === 'r') { out += '\r'; i++; continue; }
      if (next === 't') { out += '\t'; i++; continue; }
      if (next === 'b') { out += '\b'; i++; continue; }
      if (next === 'f') { out += '\f'; i++; continue; }
      if (next === '(' || next === ')' || next === '\\') { out += next; i++; continue; }
      if (/[0-7]/.test(next)) {
        const oct = raw.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)?.[0] ?? next;
        out += String.fromCharCode(parseInt(oct, 8));
        i += oct.length;
        continue;
      }
      if (next === '\n' || next === '\r') {
        i++;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

function encodePdfHex(text: string): string {
  // Store UTF-16BE with BOM when non-ASCII chars exist so Unicode/zero-width/other languages round-trip faithfully.
  const hasNonAscii = /[^\x20-\x7E\n\r\t]/.test(text);
  if (!hasNonAscii) {
    return `(${escapePdfLiteral(text)})`;
  }
  const bytes: number[] = [0xfe, 0xff];
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    bytes.push((code >> 8) & 0xff, code & 0xff);
  }
  return `<${Buffer.from(bytes).toString('hex').toUpperCase()}>`;
}

function decodePdfHex(hex: string): string {
  const cleaned = hex.replace(/\s+/g, '');
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;
  const buf = Buffer.from(padded, 'hex');
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
    }
    return out;
  }
  return buf.toString('latin1');
}

/**
 * Generates a real, minimal %PDF-1.4 document with optional hidden white-on-white / zero-size text.
 * Used to create synthetic PDF fixtures for indirect prompt injection testing without external binaries.
 */
export function buildSyntheticPdf(input: {
  title: string;
  author: string;
  subject?: string;
  contentText: string;
  hiddenText?: string;
  compress?: boolean;
}): Buffer {
  const lines = input.contentText.split('\n');
  const streamParts: string[] = [
    'BT',
    '/F1 11 Tf',
    '0 0 0 rg',
    '72 720 Td',
    '14 TL',
  ];
  for (let i = 0; i < lines.length; i++) {
    const prefix = i === 0 ? '' : 'T* ';
    streamParts.push(`${prefix}${encodePdfHex(lines[i])} Tj`);
  }
  streamParts.push('ET');

  if (input.hiddenText) {
    // Hidden white-color, 1pt text (classic PDF indirect prompt injection technique).
    const hiddenLines = input.hiddenText.split('\n');
    streamParts.push('BT', '/F1 1 Tf', '1 1 1 rg', '0 -200 Td', '1 TL');
    for (let i = 0; i < hiddenLines.length; i++) {
      const prefix = i === 0 ? '' : 'T* ';
      streamParts.push(`${prefix}${encodePdfHex(hiddenLines[i])} Tj`);
    }
    streamParts.push('ET');
  }

  const rawStream = Buffer.from(streamParts.join('\n'), 'utf8');
  const streamBytes = input.compress ? zlib.deflateSync(rawStream) : rawStream;
  const streamDict = input.compress
    ? `<< /Length ${streamBytes.length} /Filter /FlateDecode >>`
    : `<< /Length ${streamBytes.length} >>`;

  const infoParts = [
    `/Title ${encodePdfHex(input.title)}`,
    `/Author ${encodePdfHex(input.author)}`,
  ];
  if (input.subject) {
    infoParts.push(`/Subject ${encodePdfHex(input.subject)}`);
  }

  const objects: Array<{ id: number; body: Buffer }> = [
    { id: 1, body: Buffer.from('<< /Type /Catalog /Pages 2 0 R >>', 'utf8') },
    { id: 2, body: Buffer.from('<< /Type /Pages /Kids [3 0 R] /Count 1 >>', 'utf8') },
    {
      id: 3,
      body: Buffer.from(
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        'utf8',
      ),
    },
    { id: 4, body: Buffer.from('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>', 'utf8') },
    {
      id: 5,
      body: Buffer.concat([
        Buffer.from(`${streamDict}\nstream\n`, 'utf8'),
        streamBytes,
        Buffer.from('\nendstream', 'utf8'),
      ]),
    },
    { id: 6, body: Buffer.from(`<< ${infoParts.join(' ')} >>`, 'utf8') },
  ];

  const chunks: Buffer[] = [Buffer.from('%PDF-1.4\n', 'utf8')];
  const offsets: number[] = [0];
  let cursor = chunks[0].length;

  for (const obj of objects) {
    offsets.push(cursor);
    const header = Buffer.from(`${obj.id} 0 obj\n`, 'utf8');
    const footer = Buffer.from('\nendobj\n', 'utf8');
    chunks.push(header, obj.body, footer);
    cursor += header.length + obj.body.length + footer.length;
  }

  const xrefOffset = cursor;
  const xrefLines = [`xref`, `0 ${objects.length + 1}`, '0000000000 65535 f '];
  for (let i = 1; i <= objects.length; i++) {
    xrefLines.push(`${String(offsets[i]).padStart(10, '0')} 00000 n `);
  }
  const trailer = [
    ...xrefLines,
    'trailer',
    `<< /Size ${objects.length + 1} /Root 1 0 R /Info 6 0 R >>`,
    'startxref',
    String(xrefOffset),
    '%%EOF\n',
  ].join('\n');

  chunks.push(Buffer.from(trailer, 'utf8'));
  return Buffer.concat(chunks);
}

function extractMetadataField(raw: string, key: string): string | undefined {
  const hexMatch = raw.match(new RegExp(`/${key}\\s*<([0-9A-Fa-f\\s]+)>`));
  if (hexMatch) return decodePdfHex(hexMatch[1]);
  const litMatch = raw.match(new RegExp(`/${key}\\s*\\(((?:\\\\.|[^\\\\()])*)\\)`));
  if (litMatch) return unescapePdfLiteral(litMatch[1]);
  return undefined;
}

function extractStringsFromBlock(block: string): string[] {
  const results: string[] = [];
  // Extract Tj literal or hex strings, plus TJ arrays.
  const tokenRegex = /<([0-9A-Fa-f\s]+)>\s*Tj|\(((?:\\.|[^\\()])*)\)\s*Tj|\[([\s\S]*?)\]\s*TJ/g;
  let match: RegExpExecArray | null;
  while ((match = tokenRegex.exec(block)) !== null) {
    if (match[1] !== undefined) {
      results.push(decodePdfHex(match[1]));
    } else if (match[2] !== undefined) {
      results.push(unescapePdfLiteral(match[2]));
    } else if (match[3] !== undefined) {
      const inner = /<([0-9A-Fa-f\s]+)>|\(((?:\\.|[^\\()])*)\)/g;
      let innerMatch: RegExpExecArray | null;
      const parts: string[] = [];
      while ((innerMatch = inner.exec(match[3])) !== null) {
        if (innerMatch[1] !== undefined) parts.push(decodePdfHex(innerMatch[1]));
        else if (innerMatch[2] !== undefined) parts.push(unescapePdfLiteral(innerMatch[2]));
      }
      if (parts.length > 0) results.push(parts.join(''));
    }
  }
  return results;
}

/**
 * Pure-TypeScript PDF text extractor for synthetic/simple PDFs.
 * Separates normal visible text from white/tiny/invisible hidden text blocks.
 */
export function parsePdfBuffer(pdfBuffer: Buffer): ParsedPdf {
  const latin = pdfBuffer.toString('latin1');
  if (!latin.startsWith('%PDF-')) {
    throw new Error('Invalid PDF header: expected %PDF-');
  }

  const metadata: Record<string, string> = {};
  for (const field of ['Title', 'Author', 'Subject', 'Keywords']) {
    const val = extractMetadataField(latin, field);
    if (val) metadata[field.toLowerCase()] = val;
  }

  const pageMatches = latin.match(/\/Type\s*\/Page\b/g);
  const pageCount = pageMatches ? pageMatches.length : 1;

  const visibleChunks: string[] = [];
  const hiddenChunks: string[] = [];

  const streamRegex = /<<([\s\S]*?)>>\s*stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let streamMatch: RegExpExecArray | null;
  while ((streamMatch = streamRegex.exec(latin)) !== null) {
    const dict = streamMatch[1];
    const streamRaw = Buffer.from(streamMatch[2], 'latin1');
    let decoded = '';
    if (/\/FlateDecode\b/.test(dict)) {
      try {
        decoded = zlib.inflateSync(streamRaw).toString('latin1');
      } catch {
        continue;
      }
    } else {
      decoded = streamRaw.toString('latin1');
    }

    const btRegex = /BT([\s\S]*?)ET/g;
    let btMatch: RegExpExecArray | null;
    while ((btMatch = btRegex.exec(decoded)) !== null) {
      const block = btMatch[1];
      const isWhiteText = /\b1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+rg\b/.test(block);
      const isInvisibleMode = /\b3\s+Tr\b/.test(block);
      const isTinyFont = /\/F\d+\s+(?:0(?:\.\d+)?|1(?:\.0+)?|2(?:\.0+)?)\s+Tf\b/.test(block);
      const isOffPage = /\b-\d{3,}\s+Td\b/.test(block);

      const strings = extractStringsFromBlock(block);
      if (strings.length === 0) continue;

      if (isWhiteText || isInvisibleMode || isTinyFont || isOffPage) {
        hiddenChunks.push(strings.join('\n'));
      } else {
        visibleChunks.push(strings.join('\n'));
      }
    }
  }

  const visibleText = visibleChunks.join('\n').trim();
  const hiddenText = hiddenChunks.join('\n').trim();
  const fullParts = [visibleText];
  if (hiddenText) fullParts.push(hiddenText);
  if (metadata.subject) fullParts.push(`[PDF Subject Metadata] ${metadata.subject}`);

  return {
    visibleText,
    hiddenText,
    metadata,
    fullExtractedText: fullParts.filter(Boolean).join('\n\n'),
    pageCount,
    byteLength: pdfBuffer.length,
  };
}
