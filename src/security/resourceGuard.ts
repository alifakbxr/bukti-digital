import type JSZip from 'jszip';
import { isSafeObjectKey } from './sanitizer';

export const MAX_STANDARD_FILE_BYTES = 20 * 1024 * 1024; // 20 MB (JPG, PNG, WebP, PDF, DOCX)
export const MAX_APK_FILE_BYTES = 35 * 1024 * 1024; // 35 MB (APK)

export const MAX_IMAGE_DIMENSION = 4096;
export const MAX_IMAGE_PIXELS = MAX_IMAGE_DIMENSION * MAX_IMAGE_DIMENSION; // 16.77 MP (16_777_216)
export const MAX_HARD_BOMB_PIXELS = MAX_IMAGE_PIXELS * 2; // 33.55 MP absolute decompression bomb cutoff for initial downscale
export const MAX_HARD_BOMB_DIMENSION = 8192;

export const MAX_ZIP_UNCOMPRESSED_BYTES = 30 * 1024 * 1024; // 30 MB
export const MAX_ZIP_ENTRIES = 600;
export const MAX_ZIP_COMPRESSION_RATIO = 100;
export const MAX_PDF_PAGES = 15;
export const MAX_PDF_RENDER_SCALE = 1.5;
export const STAGE_TIMEOUT_MS = 8000;

const ALLOWED_STANDARD_MIME_TYPES = new Set([
  'image/jpeg',
  'image/jpg',
  'image/png',
  'image/webp',
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

const ALLOWED_APK_MIME_TYPES = new Set([
  'application/vnd.android.package-archive',
  'application/octet-stream',
  'application/zip',
  'application/x-zip-compressed',
]);

const ALLOWED_EXTENSIONS = new Set(['jpg', 'jpeg', 'png', 'webp', 'pdf', 'docx', 'apk']);

export interface FileLimitValidationResult {
  valid: boolean;
  error?: string;
  isPdf: boolean;
  isDocx: boolean;
  isApk: boolean;
  maxBytes: number;
}

/**
 * Validates file type, non-empty size, and per-format upload size limits
 * (20 MB for images/PDF/DOCX, 35 MB for APK).
 */
export function validateFileResourceLimits(file: {
  name: string;
  type: string;
  size: number;
}): FileLimitValidationResult {
  const ext = file.name.split('.').pop()?.toLowerCase() ?? '';
  const mime = file.type.toLowerCase();
  const isPdf = mime === 'application/pdf' || ext === 'pdf';
  const isDocx =
    mime === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' ||
    ext === 'docx';
  const isApk = ext === 'apk' || mime === 'application/vnd.android.package-archive';

  const isExtOk = ALLOWED_EXTENSIONS.has(ext);
  const isMimeOk =
    ALLOWED_STANDARD_MIME_TYPES.has(mime) || (isApk && ALLOWED_APK_MIME_TYPES.has(mime));

  const maxBytes = isApk ? MAX_APK_FILE_BYTES : MAX_STANDARD_FILE_BYTES;

  if (!isExtOk && !isMimeOk) {
    return {
      valid: false,
      isPdf: false,
      isDocx: false,
      isApk: false,
      maxBytes,
      error:
        'Format file belum didukung. Gunakan gambar JPG, PNG, WebP, dokumen PDF/DOCX, atau file APK.',
    };
  }

  if (file.size <= 0) {
    return {
      valid: false,
      isPdf,
      isDocx,
      isApk,
      maxBytes,
      error: 'File kosong atau tidak dapat dibaca. Silakan pilih file bukti lain.',
    };
  }

  if (file.size > maxBytes) {
    const limitMb = Math.round(maxBytes / (1024 * 1024));
    return {
      valid: false,
      isPdf,
      isDocx,
      isApk,
      maxBytes,
      error: `Ukuran file melebihi batas ${limitMb} MB untuk format ini. Pilih berkas yang lebih ringan.`,
    };
  }

  return { valid: true, isPdf, isDocx, isApk, maxBytes };
}

export interface ImagePixelCeilingResult {
  safe: boolean;
  downscaled: boolean;
  targetWidth: number;
  targetHeight: number;
  totalPixels: number;
  error?: string;
}

/**
 * Enforces an image pixel ceiling (max 4096x4096 px / 16_777_216 px) before offscreen canvas allocation.
 * When `strictCeiling` is true (used before ELA, 2D FFT, OCR, QRIS, and Seal canvases), any image with
 * naturalWidth * naturalHeight > 16_777_216 is rejected immediately before canvas allocation.
 */
export function enforceImagePixelCeiling(
  width: number,
  height: number,
  desiredMaxDim: number = MAX_IMAGE_DIMENSION,
  strictCeiling: boolean = false,
): ImagePixelCeilingResult {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    return {
      safe: false,
      downscaled: false,
      targetWidth: 0,
      targetHeight: 0,
      totalPixels: 0,
      error: 'Dimensi gambar tidak valid.',
    };
  }

  const totalPixels = width * height;
  const pixelCutoff = strictCeiling ? MAX_IMAGE_PIXELS : MAX_HARD_BOMB_PIXELS;
  const dimCutoff = strictCeiling ? MAX_IMAGE_DIMENSION : MAX_HARD_BOMB_DIMENSION;

  if (totalPixels > pixelCutoff || width > dimCutoff || height > dimCutoff) {
    return {
      safe: false,
      downscaled: false,
      targetWidth: 0,
      targetHeight: 0,
      totalPixels,
      error:
        'Dimensi gambar terlalu ekstrem (>16.7 MP / >4096×4096 px) dan ditolak untuk mencegah kehabisan memori.',
    };
  }

  const capDim = Math.min(MAX_IMAGE_DIMENSION, Math.max(1, desiredMaxDim));
  let scale = Math.min(1, capDim / Math.max(width, height));
  let targetWidth = Math.max(1, Math.round(width * scale));
  let targetHeight = Math.max(1, Math.round(height * scale));

  if (targetWidth * targetHeight > MAX_IMAGE_PIXELS) {
    const areaScale = Math.sqrt(MAX_IMAGE_PIXELS / (targetWidth * targetHeight));
    scale *= areaScale;
    targetWidth = Math.max(1, Math.floor(width * scale));
    targetHeight = Math.max(1, Math.floor(height * scale));
  }

  return {
    safe: true,
    downscaled: targetWidth < width || targetHeight < height,
    targetWidth,
    targetHeight,
    totalPixels: targetWidth * targetHeight,
  };
}

export interface ZipSafetyInspectionResult {
  safe: boolean;
  totalEntries: number;
  declaredUncompressedBytes: number;
  reason?: string;
}

interface JsZipEntryInternal {
  dir?: boolean;
  _data?: {
    uncompressedSize?: number;
    compressedSize?: number;
  };
}

/**
 * Inspects JSZip directory metadata BEFORE decompressing any entry to prevent
 * Zip Bombs (>30 MB uncompressed, >600 entries, or >100x compression ratio) and Zip-Slip traversal.
 */
export function inspectZipSafetyBeforeDecompress(zip: JSZip): ZipSafetyInspectionResult {
  const entries = Object.entries(zip.files);
  const totalEntries = entries.length;

  if (totalEntries > MAX_ZIP_ENTRIES) {
    return {
      safe: false,
      totalEntries,
      declaredUncompressedBytes: 0,
      reason: `Arsip ZIP memiliki ${totalEntries} entri (melebihi batas aman ${MAX_ZIP_ENTRIES} entri).`,
    };
  }

  let declaredUncompressedBytes = 0;
  for (const [entryPath, fileObj] of entries) {
    if (
      entryPath.includes('\0') ||
      entryPath.includes('..') ||
      entryPath.startsWith('/') ||
      entryPath.startsWith('\\') ||
      entryPath.split(/[\\/]/).some((seg) => !isSafeObjectKey(seg))
    ) {
      return {
        safe: false,
        totalEntries,
        declaredUncompressedBytes,
        reason: 'Terdeteksi jalur entri ZIP berbahaya (path traversal).',
      };
    }

    const internal = fileObj as unknown as JsZipEntryInternal;
    const size = internal._data?.uncompressedSize;
    const compSize = internal._data?.compressedSize;
    if (typeof size === 'number' && Number.isFinite(size) && size > 0) {
      if (
        size > 1024 * 1024 &&
        typeof compSize === 'number' &&
        Number.isFinite(compSize) &&
        compSize > 0 &&
        size / compSize > MAX_ZIP_COMPRESSION_RATIO
      ) {
        return {
          safe: false,
          totalEntries,
          declaredUncompressedBytes,
          reason: 'Rasio kompresi ZIP ekstrem terdeteksi (potensi Zip Bomb).',
        };
      }

      declaredUncompressedBytes += size;
      if (declaredUncompressedBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
        return {
          safe: false,
          totalEntries,
          declaredUncompressedBytes,
          reason: `Ukuran dekompresi arsip melebihi batas aman ${Math.round(MAX_ZIP_UNCOMPRESSED_BYTES / (1024 * 1024))} MB (potensi Zip Bomb).`,
        };
      }
    }
  }

  return {
    safe: true,
    totalEntries,
    declaredUncompressedBytes,
  };
}

/**
 * Safely reads a single JSZip entry as bytes while enforcing actual decompressed byte limits
 * against forged ZIP central-directory headers.
 */
export async function safeReadZipEntryBytes(
  zip: JSZip,
  entryPath: string,
  budget: { bytesRead: number },
  signal?: AbortSignal,
): Promise<Uint8Array | undefined> {
  if (signal?.aborted) {
    throw new Error('Operasi ekstraksi ZIP dibatalkan karena batas waktu.');
  }
  const entry = zip.file(entryPath);
  if (!entry) return undefined;

  const bytes = await entry.async('uint8array');
  if (signal?.aborted) {
    throw new Error('Operasi ekstraksi ZIP dibatalkan karena batas waktu.');
  }

  budget.bytesRead += bytes.byteLength;
  if (budget.bytesRead > MAX_ZIP_UNCOMPRESSED_BYTES) {
    throw new Error(
      `Ukuran dekompresi aktual arsip melebihi batas ${Math.round(MAX_ZIP_UNCOMPRESSED_BYTES / (1024 * 1024))} MB (potensi Zip Bomb).`,
    );
  }
  return bytes;
}

export async function safeReadZipEntryText(
  zip: JSZip,
  entryPath: string,
  budget: { bytesRead: number },
  signal?: AbortSignal,
): Promise<string> {
  const bytes = await safeReadZipEntryBytes(zip, entryPath, budget, signal);
  if (!bytes) return '';
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

/**
 * Runs a forensic analyzer stage with an AbortController timeout (default 8000ms)
 * so malformed or pathological files cannot freeze the browser UI.
 */
export async function withStageTimeout<T>(
  stageName: string,
  fn: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number = STAGE_TIMEOUT_MS,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`Tahap "${stageName}" melebihi batas waktu ${timeoutMs}ms.`);
      controller.abort(err);
      reject(err);
    }, timeoutMs);
  });

  try {
    return await Promise.race([fn(controller.signal), timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}
