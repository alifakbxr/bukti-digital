/**
 * Strict XSS, HTML Injection, URL Defanging, and Prototype-Pollution Guards
 * for untrusted data parsed from EXIF/XMP, OCR, QRIS, PDF, DOCX, and APK files.
 */

const DANGEROUS_SCHEME_RE = /^\s*(javascript|data|vbscript|file|about)\s*:/i;
const CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);

/**
 * Strips null bytes, control characters, and HTML tag delimiters (<, >),
 * normalizes whitespace, and caps output length.
 */
export function sanitizeUntrustedString(value: unknown, maxLength: number = 512): string {
  if (value === null || value === undefined) return '';
  const raw = typeof value === 'string' ? value : String(value);
  return raw
    .replace(CONTROL_CHARS_RE, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

/**
 * Defangs untrusted URLs so they are strictly inert, non-clickable text:
 * - Blocks dangerous schemes (javascript:, data:, vbscript:, file:)
 * - Replaces http:// -> hxxp:// and https:// -> hxxps://
 * - Replaces dots (.) -> [.] so messaging apps / browsers do not auto-linkify
 */
export function defangUrl(rawUrl: string): string {
  const cleaned = sanitizeUntrustedString(rawUrl, 512);
  if (!cleaned) return '';

  if (cleaned.startsWith('[BLOCKED-SCHEME] ')) {
    return cleaned;
  }

  if (DANGEROUS_SCHEME_RE.test(cleaned)) {
    const neutralized = cleaned.replace(
      /^(javascript|data|vbscript|file|about)\s*:/i,
      '$1[COLON]',
    );
    return `[BLOCKED-SCHEME] ${neutralized.replace(/(?<!\[)\.(?!\])/g, '[.]')}`;
  }

  return cleaned
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/(?<!\[)\.(?!\])/g, '[.]');
}

/**
 * Finds and defangs any embedded URLs or dangerous schemes inside arbitrary plain text
 * (e.g., OCR snippets, PDF/DOCX previews, or non-QRIS QR text).
 */
export function defangUrlsInText(rawText: string, maxLength: number = 512): string {
  const cleaned = sanitizeUntrustedString(rawText, maxLength);
  if (!cleaned) return '';
  return cleaned.replace(
    /(?:(?:https?|wss?|ftp):\/\/|(?:javascript|data|vbscript)\s*:)[^\s<>"'\\]{2,200}/gi,
    (match) => defangUrl(match),
  );
}

export function isSafeObjectKey(key: string): boolean {
  return !FORBIDDEN_KEYS.has(key);
}

/**
 * Recursively clones untrusted objects/arrays while dropping __proto__, prototype, and constructor
 * keys and sanitizing string leaves against control characters / HTML delimiters.
 */
export function stripPrototypePollution<T>(input: T, depth: number = 0): T {
  if (depth > 12 || input === null || input === undefined) {
    return input;
  }

  if (typeof input === 'string') {
    return sanitizeUntrustedString(input, 1024) as unknown as T;
  }

  if (
    typeof input !== 'object' ||
    input instanceof Date ||
    input instanceof Uint8Array ||
    input instanceof ArrayBuffer
  ) {
    return input;
  }

  if (Array.isArray(input)) {
    return input.slice(0, 200).map((item) => stripPrototypePollution(item, depth + 1)) as unknown as T;
  }

  const out: Record<string, unknown> = {};
  for (const key of Object.keys(input as Record<string, unknown>)) {
    if (!isSafeObjectKey(key)) continue;
    const val = (input as Record<string, unknown>)[key];
    out[key] = stripPrototypePollution(val, depth + 1);
  }
  return out as T;
}
