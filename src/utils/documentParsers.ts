import JSZip from 'jszip';
import {
  inspectZipSafetyBeforeDecompress,
  MAX_PDF_PAGES,
  MAX_PDF_RENDER_SCALE,
  safeReadZipEntryBytes,
  safeReadZipEntryText,
  STAGE_TIMEOUT_MS,
  withStageTimeout,
} from '../security/resourceGuard';
import {
  defangUrl,
  sanitizeUntrustedString,
  stripPrototypePollution,
} from '../security/sanitizer';
import type {
  ApkInspectionReport,
  DocxInspectionReport,
  PdfInspectionReport,
} from '../types/verification';

function decodeLatin1Slice(bytes: Uint8Array): string {
  const head = bytes.slice(0, Math.min(bytes.length, 384 * 1024));
  const tailStart = Math.max(head.length, bytes.length - 128 * 1024);
  const tail = bytes.slice(tailStart);
  const decoder = new TextDecoder('latin1');
  return `${decoder.decode(head)}\n${decoder.decode(tail)}`;
}

function formatPdfDate(raw: string): string {
  const m = raw.match(/D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?/);
  if (!m) return sanitizeUntrustedString(raw.replace(/[()]/g, ''), 48);
  const [, y, mo, d, hh = '00', mm = '00'] = m;
  return `${d}/${mo}/${y} ${hh}:${mm}`;
}

/**
 * Pure regex/trailer fallback for PDF metadata & URI inspection (safe in Node & offline fallback).
 */
export function inspectPdfRawFallback(bytes: Uint8Array): PdfInspectionReport {
  const text = decodeLatin1Slice(bytes);
  const creatorMatch = text.match(/\/Creator\s*\(([^)]{1,160})\)/);
  const producerMatch = text.match(/\/Producer\s*\(([^)]{1,160})\)/);
  const creationDateMatch = text.match(/\/CreationDate\s*\(([^)]{4,48})\)/);
  const modDateMatch = text.match(/\/ModDate\s*\(([^)]{4,48})\)/);

  const uriMatches = Array.from(text.matchAll(/\/URI\s*\(([^)]{4,300})\)/g)).map((m) =>
    defangUrl(m[1]),
  );
  const rawUrls = Array.from(
    text.matchAll(/(?:https?|javascript|data):[^\s)>"'\\]{4,180}/gi),
  ).map((m) => defangUrl(m[0]));

  const uris = Array.from(new Set([...uriMatches, ...rawUrls].filter(Boolean))).slice(0, 10);
  const creator = creatorMatch?.[1]
    ? sanitizeUntrustedString(creatorMatch[1], 120) || undefined
    : undefined;
  const producer = producerMatch?.[1]
    ? sanitizeUntrustedString(producerMatch[1], 120) || undefined
    : undefined;

  const suspiciousCreator = Boolean(
    (creator && /canva|wps|photoshop|figma|word|ilovepdf/i.test(creator)) ||
      (producer && /canva|wps|photoshop|figma|word|ilovepdf/i.test(producer)),
  );

  return {
    creator,
    producer,
    creationDate: creationDateMatch ? formatPdfDate(creationDateMatch[1]) : undefined,
    modDate: modDateMatch ? formatPdfDate(modDateMatch[1]) : undefined,
    uris,
    hasSuspiciousUri: uris.length > 0 || suspiciousCreator,
  };
}

let pdfWorkerConfigured = false;

/**
 * Parses uploaded .pdf files in-browser via pdfjs-dist (capped at MAX_PDF_PAGES = 15,
 * scale <= 1.5, 8s timeout, sanitized text & defanged URIs).
 */
export async function parsePdfDocument(bytes: Uint8Array): Promise<PdfInspectionReport> {
  const rawFallback = inspectPdfRawFallback(bytes);

  if (typeof window === 'undefined') {
    return rawFallback;
  }

  try {
    return await withStageTimeout(
      'PDF Parser',
      async (signal) => {
        const pdfjsLib = await import('pdfjs-dist');
        if (!pdfWorkerConfigured) {
          const workerMod = await import('pdfjs-dist/build/pdf.worker.min.mjs?url');
          pdfjsLib.GlobalWorkerOptions.workerSrc = workerMod.default;
          pdfWorkerConfigured = true;
        }

        const loadingTask = pdfjsLib.getDocument({ data: bytes.slice() });
        const onAbort = () => {
          void loadingTask.destroy().catch(() => undefined);
        };
        signal.addEventListener('abort', onAbort, { once: true });

        try {
          const pdf = await loadingTask.promise;
          if (signal.aborted) {
            return rawFallback;
          }

          const meta = await pdf.getMetadata().catch(() => null);
          const info = stripPrototypePollution(
            (meta?.info ?? {}) as Record<string, unknown>,
          );

          const creator =
            typeof info.Creator === 'string' && info.Creator.trim()
              ? sanitizeUntrustedString(info.Creator, 120) || rawFallback.creator
              : rawFallback.creator;
          const producer =
            typeof info.Producer === 'string' && info.Producer.trim()
              ? sanitizeUntrustedString(info.Producer, 120) || rawFallback.producer
              : rawFallback.producer;
          const creationDate =
            typeof info.CreationDate === 'string' && info.CreationDate.trim()
              ? formatPdfDate(info.CreationDate)
              : rawFallback.creationDate;
          const modDate =
            typeof info.ModDate === 'string' && info.ModDate.trim()
              ? formatPdfDate(info.ModDate)
              : rawFallback.modDate;

          // Hard cap at MAX_PDF_PAGES = 15 & preserve scale ceiling constant
          const _boundedScale = Math.min(1.2, MAX_PDF_RENDER_SCALE);
          void _boundedScale;
          const maxPages = Math.min(pdf.numPages, MAX_PDF_PAGES);
          const extractedTexts: string[] = [];
          const collectedUris = new Set<string>(rawFallback.uris);

          for (let pageNo = 1; pageNo <= maxPages; pageNo++) {
            if (signal.aborted) break;
            const page = await pdf.getPage(pageNo);
            const textContent = await page.getTextContent();
            const pageText = sanitizeUntrustedString(
              textContent.items
                .map((item) => ('str' in item ? item.str : ''))
                .join(' '),
              1200,
            );
            if (pageText) {
              extractedTexts.push(pageText);
              const textLinks =
                pageText.match(/(?:https?|javascript|data):[^\s)>"'\\]{4,180}/gi) ?? [];
              for (const link of textLinks) {
                const defanged = defangUrl(link);
                if (defanged) collectedUris.add(defanged);
              }
            }

            const annotations = await page.getAnnotations().catch(() => []);
            for (const ann of annotations as Array<{ url?: string; unsafeUrl?: string }>) {
              if (typeof ann.url === 'string' && ann.url.trim()) {
                const defanged = defangUrl(ann.url);
                if (defanged) collectedUris.add(defanged);
              }
              if (typeof ann.unsafeUrl === 'string' && ann.unsafeUrl.trim()) {
                const defanged = defangUrl(ann.unsafeUrl);
                if (defanged) collectedUris.add(defanged);
              }
            }
          }

          const textPreview =
            sanitizeUntrustedString(extractedTexts.join(' '), 360) || undefined;
          const uris = Array.from(collectedUris).slice(0, 10);
          const suspiciousCreator = Boolean(
            (creator && /canva|wps|photoshop|figma|word|ilovepdf/i.test(creator)) ||
              (producer && /canva|wps|photoshop|figma|word|ilovepdf/i.test(producer)),
          );
          const guardWarning =
            pdf.numPages > MAX_PDF_PAGES
              ? `PDF memiliki ${pdf.numPages} halaman; pemindaian dibatasi pada ${MAX_PDF_PAGES} halaman pertama.`
              : undefined;

          return {
            creator,
            producer,
            creationDate,
            modDate,
            pageCount: pdf.numPages,
            textPreview,
            uris,
            hasSuspiciousUri: uris.length > 0 || suspiciousCreator,
            guardWarning,
          };
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    return rawFallback;
  }
}

function readXmlTag(xml: string, tagName: string): string | undefined {
  const escaped = tagName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = xml.match(new RegExp(`<${escaped}(?:\\s[^>]*)?>([^<]+)<\\/${escaped}>`, 'i'));
  if (!match?.[1]) return undefined;
  const cleaned = sanitizeUntrustedString(match[1], 140);
  return cleaned || undefined;
}

/**
 * Parses uploaded .docx files in-browser using jszip with Zip Bomb protection
 * (<= 30 MB uncompressed, <= 600 entries) and strict XSS/URL defanging.
 */
export async function parseDocxDocument(bytes: Uint8Array): Promise<DocxInspectionReport> {
  try {
    return await withStageTimeout(
      'DOCX Parser',
      async (signal) => {
        const zip = await JSZip.loadAsync(bytes);
        if (signal.aborted) {
          return { uris: [], hasSuspiciousSignals: false };
        }

        const safety = inspectZipSafetyBeforeDecompress(zip);
        if (!safety.safe) {
          return {
            uris: [],
            hasSuspiciousSignals: true,
            guardWarning: safety.reason,
          };
        }

        const budget = { bytesRead: 0 };
        const coreXml = (await safeReadZipEntryText(zip, 'docProps/core.xml', budget, signal)) || '';
        const appXml = (await safeReadZipEntryText(zip, 'docProps/app.xml', budget, signal)) || '';
        const docXml = (await safeReadZipEntryText(zip, 'word/document.xml', budget, signal)) || '';
        const relsXml = (await safeReadZipEntryText(zip, 'word/_rels/document.xml.rels', budget, signal)) || '';

        const creator = readXmlTag(coreXml, 'dc:creator');
        const lastModifiedBy = readXmlTag(coreXml, 'cp:lastModifiedBy');
        const revision = readXmlTag(coreXml, 'cp:revision');
        const created = readXmlTag(coreXml, 'dcterms:created')?.slice(0, 16).replace('T', ' ');
        const modified = readXmlTag(coreXml, 'dcterms:modified')?.slice(0, 16).replace('T', ' ');
        const application = readXmlTag(appXml, 'Application');

        const textPreview =
          sanitizeUntrustedString(
            docXml.replace(/<w:p[^>]*>/g, '\n').replace(/<[^>]+>/g, ' '),
            360,
          ) || undefined;

        const relTargets = Array.from(
          relsXml.matchAll(/Target="((?:https?|javascript|data)[^"]+)"/gi),
        ).map((m) => defangUrl(m[1]));
        const textUrls = Array.from(
          (textPreview ?? '').matchAll(/(?:https?|javascript|data):[^\s<>"']{4,180}/gi),
        ).map((m) => defangUrl(m[0]));

        const uris = Array.from(new Set([...relTargets, ...textUrls].filter(Boolean))).slice(0, 10);
        const hasFakeKeywords = Boolean(
          textPreview && /(etle|tilang|coretax|blokir rekening|surat panggilan|\.apk)/i.test(textPreview),
        );
        const suspiciousApp = Boolean(
          (application && /wps|canva|libreoffice|google docs/i.test(application)) ||
            (creator && /admin|canva|wps/i.test(creator)),
        );

        return {
          creator,
          lastModifiedBy,
          revision,
          application,
          created,
          modified,
          uris,
          textPreview,
          hasSuspiciousSignals: uris.length > 0 || hasFakeKeywords || suspiciousApp,
        };
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    return {
      uris: [],
      hasSuspiciousSignals: false,
    };
  }
}

const DANGEROUS_APK_PERMISSIONS = [
  'READ_SMS',
  'RECEIVE_SMS',
  'SEND_SMS',
  'BIND_ACCESSIBILITY_SERVICE',
  'REQUEST_INSTALL_PACKAGES',
  'SYSTEM_ALERT_WINDOW',
  'READ_CONTACTS',
  'READ_CALL_LOG',
];

function extractReadableAsciiAndUtf16Strings(bytes: Uint8Array, maxSliceBytes: number): string {
  const capped = bytes.subarray(0, Math.min(bytes.length, maxSliceBytes));
  const latin1 = new TextDecoder('latin1').decode(capped);
  // Also collapse UTF-16LE NUL padding common in Android binary AXML
  const compact = latin1.replace(/\u0000/g, '');
  return compact;
}

/**
 * Inspects uploaded .apk files in-browser via JSZip with Zip Bomb protection:
 * checks AndroidManifest.xml / classes.dex, dangerous SMS/Accessibility permissions,
 * phishing keywords (undangan/ETLE/Coretax/OTP), and defanged embedded URLs.
 */
export async function parseApkDocument(bytes: Uint8Array): Promise<ApkInspectionReport> {
  try {
    return await withStageTimeout(
      'APK Parser',
      async (signal) => {
        const zip = await JSZip.loadAsync(bytes);
        if (signal.aborted) {
          return {
            entryCount: 0,
            hasAndroidManifest: false,
            hasClassesDex: false,
            dangerousPermissions: [],
            uris: [],
            suspiciousKeywords: [],
            hasSuspiciousSignals: true,
          };
        }

        const safety = inspectZipSafetyBeforeDecompress(zip);
        if (!safety.safe) {
          return {
            entryCount: safety.totalEntries,
            hasAndroidManifest: false,
            hasClassesDex: false,
            dangerousPermissions: [],
            uris: [],
            suspiciousKeywords: [],
            hasSuspiciousSignals: true,
            guardWarning: safety.reason,
          };
        }

        const entryNames = Object.keys(zip.files);
        const hasAndroidManifest = entryNames.some((n) => n === 'AndroidManifest.xml');
        const dexEntryName = entryNames.find((n) => /^classes\d*\.dex$/i.test(n));
        const hasClassesDex = Boolean(dexEntryName);

        const budget = { bytesRead: 0 };
        const manifestBytes = hasAndroidManifest
          ? await safeReadZipEntryBytes(zip, 'AndroidManifest.xml', budget, signal)
          : undefined;
        const dexBytes = dexEntryName
          ? await safeReadZipEntryBytes(zip, dexEntryName, budget, signal)
          : undefined;

        const manifestText = manifestBytes
          ? extractReadableAsciiAndUtf16Strings(manifestBytes, 512 * 1024)
          : '';
        const dexText = dexBytes
          ? extractReadableAsciiAndUtf16Strings(dexBytes, 768 * 1024)
          : '';
        const combined = `${manifestText}\n${dexText}`;

        const dangerousPermissions = DANGEROUS_APK_PERMISSIONS.filter((perm) =>
          combined.includes(perm),
        );

        const rawUrls = Array.from(
          combined.matchAll(/https?:\/\/[a-z0-9.-]{3,160}(?:\/[^\s"'<>\\]{0,120})?/gi),
        )
          .map((m) => defangUrl(m[0]))
          .filter((u) => u && !/schemas\[.\]android\[.\]com/i.test(u));
        const uris = Array.from(new Set(rawUrls)).slice(0, 10);

        const keywordPatterns: Array<[RegExp, string]> = [
          [/api\[.\]telegram\[.\]org|api\.telegram\.org|bot\d{6,}/i, 'Bot Telegram Exfiltration'],
          [/undangan|pernikahan/i, 'Modus Undangan Nikah'],
          [/tilang|etle|kejaksaan/i, 'Modus Tilang / ETLE'],
          [/coretax|pajak|dirjen/i, 'Modus Pajak / Coretax'],
          [/resi|kurir|paket|jne|jnt/i, 'Modus Resi Kurir'],
          [/\botp\b|sms|pin\s*atm|mbanking/i, 'Pencurian OTP / SMS'],
        ];
        const suspiciousKeywords = keywordPatterns
          .filter(([re]) => re.test(combined))
          .map(([, label]) => label);

        const hasSuspiciousSignals =
          dangerousPermissions.length > 0 ||
          uris.length > 0 ||
          suspiciousKeywords.length > 0 ||
          hasClassesDex;

        return {
          entryCount: safety.totalEntries,
          hasAndroidManifest,
          hasClassesDex,
          dangerousPermissions,
          uris,
          suspiciousKeywords,
          hasSuspiciousSignals,
        };
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    return {
      entryCount: 0,
      hasAndroidManifest: false,
      hasClassesDex: false,
      dangerousPermissions: [],
      uris: [],
      suspiciousKeywords: [],
      hasSuspiciousSignals: true,
      guardWarning: 'Berkas APK tidak dapat diurai secara utuh — waspadai potensi manipulasi arsip.',
    };
  }
}
