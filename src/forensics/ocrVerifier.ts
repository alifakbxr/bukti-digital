import { detectInstitutionFromText } from '../constants/banks';
import {
  enforceImagePixelCeiling,
  MAX_IMAGE_DIMENSION,
  STAGE_TIMEOUT_MS,
  withStageTimeout,
} from '../security/resourceGuard';
import { sanitizeUntrustedString } from '../security/sanitizer';
import type { OcrReport } from '../types/verification';
import { maskAccountNumber } from '../utils/forensicHelpers';

export interface WordBbox {
  text: string;
  confidence: number;
  bbox: { x0: number; y0: number; x1: number; y1: number };
}

export interface RgbPatchDetectionResult {
  hasPatchAnomaly: boolean;
  maxDeltaRgb: number;
  flaggedBox?: WordBbox['bbox'];
}

export interface BaselineAlignmentResult {
  isAligned: boolean;
  maxDeltaYPx: number;
  maxHeightDiffPx: number;
}

export interface ExtendedOcrReport extends OcrReport {
  words: WordBbox[];
  rgbPatch: RgbPatchDetectionResult;
  baselineAlignment: BaselineAlignmentResult;
}

function parseIndonesianCurrencyNumber(rawDigits: string): number | null {
  const cleaned = rawDigits.replace(/\s+/g, '').replace(/,\d{2}$/, '');
  const digitsOnly = cleaned.replace(/[.,]/g, '');
  if (!/^\d{3,12}$/.test(digitsOnly)) return null;
  const val = Number(digitsOnly);
  return Number.isFinite(val) && val > 0 ? val : null;
}

/**
 * Pure parser for Indonesian bank/e-wallet receipt OCR text across all 36 institutions.
 */
export function parseIndonesianReceiptText(
  rawText: string,
  fallbackFileName: string = '',
): OcrReport {
  const text = rawText.trim();
  if (!text) {
    return { status: 'unavailable' };
  }

  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const extractedBank = detectInstitutionFromText(`${text}\n${fallbackFileName}`);

  let nominal: number | undefined;
  let adminFee: number | undefined;
  let total: number | undefined;
  const allAmounts: number[] = [];

  for (const line of lines) {
    const lower = line.toLowerCase();
    const moneyMatch = line.match(/(?:rp|idr)\.?\s*([0-9][0-9.,]{1,16})/i);
    if (!moneyMatch) continue;

    const val = parseIndonesianCurrencyNumber(moneyMatch[1]);
    if (val === null) continue;
    allAmounts.push(val);

    if (/admin|biaya|fee/i.test(lower)) {
      adminFee = val;
    } else if (/total|jumlah bayar|total transaksi|total bayar/i.test(lower)) {
      total = val;
    } else if (/nominal|jumlah transfer|amount|nilai/i.test(lower) && nominal === undefined) {
      nominal = val;
    }
  }

  if (adminFee === undefined && /(?:admin|biaya)[^0-9]*(?:rp\.?\s*0\b|gratis)/i.test(text)) {
    adminFee = 0;
  }

  if (nominal === undefined && allAmounts.length > 0) {
    nominal = allAmounts[0];
  }
  if (total === undefined && allAmounts.length > 1) {
    total = allAmounts[allAmounts.length - 1];
  } else if (total === undefined && nominal !== undefined) {
    total = nominal + (adminFee ?? 0);
  }

  const refMatch = text.match(
    /(?:no\.?\s*ref(?:erensi)?|ref\s*id|id\s*transaksi|kode\s*referensi)\s*[:#-]?\s*([A-Z0-9-]{6,26})/i,
  );
  const timeMatch = text.match(
    /(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|Mei|Jun|Jul|Agu|Sep|Okt|Nov|Des)[a-z]*\s+\d{4})[^\n]{0,20}(\d{2}[:.]\d{2}(?:[:.]\d{2})?\s*(?:WIB|WITA|WIT)?)/i,
  );
  const labeledAcctMatch = text.match(
    /(?:no\.?\s*rek(?:ening)?|rekening(?:\s+tujuan)?|tujuan|account)\s*[:#-]?\s*(\d{9,18})/i,
  );
  const genericAcctMatch = text.match(/(?:^|\s)(\d{9,18})\b/);
  const acctDigits = labeledAcctMatch?.[1] ?? genericAcctMatch?.[1];

  let arithmeticConsistent: boolean | undefined;
  let status: OcrReport['status'] = 'partial';

  if (typeof nominal === 'number' && typeof total === 'number') {
    const expected = nominal + (adminFee ?? 0);
    arithmeticConsistent = expected === total;
    status = arithmeticConsistent ? 'matched' : 'mismatch';
  } else if (extractedBank || refMatch || allAmounts.length > 0) {
    status = 'partial';
  }

  return {
    status,
    extractedBank: extractedBank ? sanitizeUntrustedString(extractedBank, 80) : extractedBank,
    nominal,
    adminFee,
    total,
    referenceId: refMatch?.[1] ? sanitizeUntrustedString(refMatch[1], 40) : undefined,
    timestampText: timeMatch
      ? sanitizeUntrustedString(`${timeMatch[1]} ${timeMatch[2]}`, 60)
      : undefined,
    maskedAccount: acctDigits ? maskAccountNumber(acctDigits) : undefined,
    snippet: sanitizeUntrustedString(lines.slice(0, 4).join(' • '), 220),
    arithmeticConsistent,
  };
}

function medianNum(vals: number[]): number {
  if (vals.length === 0) return 0;
  const s = [...vals].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 === 0 ? (s[m - 1] + s[m]) / 2 : s[m];
}

/**
 * Samples RGB pixel background values immediately around numeric/currency bounding boxes
 * vs. wider surrounding receipt background to detect painted cover-up rectangles (ΔRGB > 12).
 */
export function detectRgbPatchAroundBbox(
  rgbaData: Uint8ClampedArray,
  width: number,
  height: number,
  boxes: WordBbox[],
): RgbPatchDetectionResult {
  const numericBoxes = boxes.filter((b) => /\d|rp|idr/i.test(b.text));
  let maxDeltaRgb = 0;
  let flaggedBox: WordBbox['bbox'] | undefined;

  for (const item of numericBoxes) {
    const { x0, y0, x1, y1 } = item.bbox;
    if (x1 <= x0 || y1 <= y0) continue;

    // Inner margin: 3-6px just outside text bbox
    const innerR: number[] = [];
    const innerG: number[] = [];
    const innerB: number[] = [];

    const ix0 = Math.max(0, Math.floor(x0) - 6);
    const iy0 = Math.max(0, Math.floor(y0) - 6);
    const ix1 = Math.min(width - 1, Math.ceil(x1) + 6);
    const iy1 = Math.min(height - 1, Math.ceil(y1) + 6);

    for (let y = iy0; y <= iy1; y++) {
      for (let x = ix0; x <= ix1; x++) {
        // Only sample outside the tight glyph box itself
        if (x >= x0 - 1 && x <= x1 + 1 && y >= y0 - 1 && y <= y1 + 1) continue;
        const p = (y * width + x) * 4;
        // Skip dark glyph anti-aliased strokes; sample background-like pixels
        if (rgbaData[p] + rgbaData[p + 1] + rgbaData[p + 2] < 360) continue;
        innerR.push(rgbaData[p]);
        innerG.push(rgbaData[p + 1]);
        innerB.push(rgbaData[p + 2]);
      }
    }

    // Outer margin: 22-34px away from the box
    const outerR: number[] = [];
    const outerG: number[] = [];
    const outerB: number[] = [];

    const ox0 = Math.max(0, Math.floor(x0) - 34);
    const oy0 = Math.max(0, Math.floor(y0) - 28);
    const ox1 = Math.min(width - 1, Math.ceil(x1) + 34);
    const oy1 = Math.min(height - 1, Math.ceil(y1) + 28);

    for (let y = oy0; y <= oy1; y += 2) {
      for (let x = ox0; x <= ox1; x += 2) {
        if (x >= x0 - 16 && x <= x1 + 16 && y >= y0 - 14 && y <= y1 + 14) continue;
        const p = (y * width + x) * 4;
        if (rgbaData[p] + rgbaData[p + 1] + rgbaData[p + 2] < 360) continue;
        outerR.push(rgbaData[p]);
        outerG.push(rgbaData[p + 1]);
        outerB.push(rgbaData[p + 2]);
      }
    }

    if (innerR.length < 8 || outerR.length < 8) continue;

    const dr = medianNum(innerR) - medianNum(outerR);
    const dg = medianNum(innerG) - medianNum(outerG);
    const db = medianNum(innerB) - medianNum(outerB);
    const deltaRgb = Math.hypot(dr, dg, db);

    if (deltaRgb > maxDeltaRgb) {
      maxDeltaRgb = deltaRgb;
      if (deltaRgb > 12) {
        flaggedBox = item.bbox;
      }
    }
  }

  return {
    hasPatchAnomaly: maxDeltaRgb > 12,
    maxDeltaRgb: Number(maxDeltaRgb.toFixed(1)),
    flaggedBox,
  };
}

/**
 * Checks whether currency symbol ("Rp") and numeric tokens on the same horizontal line
 * share consistent vertical baseline (|Δy| <= 3px) and font height.
 */
export function checkRowBaselineAlignment(rows: WordBbox[][]): BaselineAlignmentResult {
  let maxDeltaYPx = 0;
  let maxHeightDiffPx = 0;

  for (const row of rows) {
    const currencyWords = row.filter((w) => /^(rp\.?|idr|\d[\d.,]*)$/i.test(w.text.trim()));
    if (currencyWords.length < 2) continue;

    const yBottoms = currencyWords.map((w) => w.bbox.y1);
    const heights = currencyWords.map((w) => w.bbox.y1 - w.bbox.y0);
    const dy = Math.max(...yBottoms) - Math.min(...yBottoms);
    const dh = Math.max(...heights) - Math.min(...heights);

    if (dy > maxDeltaYPx) maxDeltaYPx = dy;
    if (dh > maxHeightDiffPx) maxHeightDiffPx = dh;
  }

  return {
    isAligned: maxDeltaYPx <= 3,
    maxDeltaYPx: Number(maxDeltaYPx.toFixed(1)),
    maxHeightDiffPx: Number(maxHeightDiffPx.toFixed(1)),
  };
}

async function getCanvasRgbaFromUrl(
  imageUrl: string,
): Promise<{ data: Uint8ClampedArray; width: number; height: number } | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') return null;
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.crossOrigin = 'anonymous';
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Gagal memuat gambar OCR'));
      el.src = imageUrl;
    });
    const natW = img.naturalWidth || img.width;
    const natH = img.naturalHeight || img.height;
    const ceiling = enforceImagePixelCeiling(natW, natH, MAX_IMAGE_DIMENSION, true);
    if (!ceiling.safe) return null;

    const w = ceiling.targetWidth;
    const h = ceiling.targetHeight;
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.drawImage(img, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;
    ctx.clearRect(0, 0, w, h);
    canvas.width = 0;
    canvas.height = 0;
    return { data, width: w, height: h };
  } catch {
    return null;
  }
}

type TesseractWorker = Awaited<ReturnType<typeof import('tesseract.js')['createWorker']>>;
let pooledOcrWorker: TesseractWorker | null = null;
let isWorkerBusy = false;

/**
 * Forcibly terminates the pooled OCR worker (e.g. on 8s AbortController timeout or RAM wipe)
 * so orphaned Web Workers never consume container/browser memory.
 */
export async function terminateOcrWorker(): Promise<void> {
  if (pooledOcrWorker) {
    const worker = pooledOcrWorker;
    pooledOcrWorker = null;
    isWorkerBusy = false;
    try {
      await (worker as { terminate: () => Promise<unknown> }).terminate();
    } catch {
      // ignore termination error
    }
  }
}

async function getOrCreatePooledWorker(signal: AbortSignal): Promise<TesseractWorker> {
  if (pooledOcrWorker && !isWorkerBusy) {
    isWorkerBusy = true;
    return pooledOcrWorker;
  }
  if (pooledOcrWorker && isWorkerBusy) {
    await terminateOcrWorker();
  }
  const { createWorker } = await import('tesseract.js');
  if (signal.aborted) {
    throw new Error('Tahap OCR dibatalkan sebelum worker siap.');
  }
  pooledOcrWorker = await createWorker('eng', 1, {
    logger: () => {
      // suppress progress chatter
    },
  });
  isWorkerBusy = true;
  return pooledOcrWorker;
}

/**
 * Layer 5: Runs real tesseract.js OCR with word bounding boxes, RGB patch cover-up detection,
 * row baseline alignment verification, and Indonesian receipt math verification.
 */
export async function runOcrVerifier(
  imageUrl: string,
  fileName: string = '',
): Promise<ExtendedOcrReport> {
  const emptyReport: ExtendedOcrReport = {
    status: 'unavailable',
    words: [],
    rgbPatch: { hasPatchAnomaly: false, maxDeltaRgb: 0 },
    baselineAlignment: { isAligned: true, maxDeltaYPx: 0, maxHeightDiffPx: 0 },
  };

  if (typeof window === 'undefined' || !imageUrl) {
    return emptyReport;
  }

  try {
    return await withStageTimeout(
      'OCR Verifier',
      async (signal) => {
        if (signal.aborted) return emptyReport;

        // On abort/timeout, forcibly terminate and drop the worker
        const onAbort = () => {
          void terminateOcrWorker();
        };
        signal.addEventListener('abort', onAbort, { once: true });

        try {
          const worker = await getOrCreatePooledWorker(signal);
          if (signal.aborted) return emptyReport;

          const result = await worker.recognize(imageUrl, {}, { text: true, blocks: true });
          if (signal.aborted) return emptyReport;

          const text = sanitizeUntrustedString(result.data?.text ?? '', 4000);
          const parsed = parseIndonesianReceiptText(text, fileName);

          const words: WordBbox[] = [];
          const rows: WordBbox[][] = [];

          for (const block of result.data?.blocks ?? []) {
            for (const para of block.paragraphs ?? []) {
              for (const line of para.lines ?? []) {
                const rowWords: WordBbox[] = [];
                for (const w of line.words ?? []) {
                  const item: WordBbox = {
                    text: sanitizeUntrustedString(w.text, 64),
                    confidence: w.confidence,
                    bbox: {
                      x0: w.bbox.x0,
                      y0: w.bbox.y0,
                      x1: w.bbox.x1,
                      y1: w.bbox.y1,
                    },
                  };
                  words.push(item);
                  rowWords.push(item);
                }
                if (rowWords.length > 0) rows.push(rowWords);
              }
            }
          }

          const rgba = await getCanvasRgbaFromUrl(imageUrl);
          const rgbPatch = rgba
            ? detectRgbPatchAroundBbox(rgba.data, rgba.width, rgba.height, words)
            : { hasPatchAnomaly: false, maxDeltaRgb: 0 };
          const baselineAlignment = checkRowBaselineAlignment(rows);

          return {
            ...parsed,
            words,
            rgbPatch,
            baselineAlignment,
          };
        } finally {
          isWorkerBusy = false;
          signal.removeEventListener('abort', onAbort);
        }
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    // If timed out or crashed, guarantee broken worker is destroyed
    void terminateOcrWorker();
    return emptyReport;
  }
}
