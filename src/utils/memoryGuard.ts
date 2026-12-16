import { terminateOcrWorker } from '../forensics/ocrVerifier';
import { rateLimiter } from '../security/rateLimiter';
import { enforceImagePixelCeiling } from '../security/resourceGuard';
import type { VerificationResult } from '../types/verification';

const activeObjectUrls = new Set<string>();

export function trackObjectUrl(url: string): string {
  if (url && url.startsWith('blob:')) {
    activeObjectUrls.add(url);
  }
  return url;
}

export function revokeObjectUrlSafely(url?: string | null): void {
  if (!url || !url.startsWith('blob:')) return;
  try {
    if (typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
      URL.revokeObjectURL(url);
    }
  } catch {
    // ignore revocation error
  } finally {
    activeObjectUrls.delete(url);
  }
}

export function revokeAllTrackedObjectUrls(): number {
  const count = activeObjectUrls.size;
  for (const url of Array.from(activeObjectUrls)) {
    revokeObjectUrlSafely(url);
  }
  return count;
}

export function getActiveTrackedObjectUrlCount(): number {
  return activeObjectUrls.size;
}

/**
 * Overwrites a Uint8Array or ArrayBuffer in RAM with zeros before releasing references.
 */
export function zeroizeBuffer(buffer?: ArrayBuffer | Uint8Array | null): void {
  if (!buffer) return;
  try {
    if (buffer instanceof Uint8Array) {
      buffer.fill(0);
    } else if (buffer instanceof ArrayBuffer) {
      new Uint8Array(buffer).fill(0);
    }
  } catch {
    // ignore detached buffer errors
  }
}

/**
 * Loads an image Blob/File via URL.createObjectURL and immediately revokes the object URL
 * inside both img.onload and img.onerror so zero blob URLs ever linger in browser memory.
 */
export function loadImageWithImmediateRevoke(
  source: Blob,
  timeoutMs: number = 5000,
): Promise<HTMLImageElement> {
  if (typeof URL === 'undefined' || typeof Image === 'undefined') {
    return Promise.reject(new Error('Browser Image/URL API tidak tersedia.'));
  }
  const objectUrl = trackObjectUrl(URL.createObjectURL(source));
  return new Promise<HTMLImageElement>((resolve, reject) => {
    const img = new Image();
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      img.onload = null;
      img.onerror = null;
      img.src = '';
      revokeObjectUrlSafely(objectUrl);
      reject(
        new Error(
          'Batas waktu decode gambar habis (5 detik). Berkas gambar mungkin rusak atau tidak valid.',
        ),
      );
    }, timeoutMs);

    img.onload = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      revokeObjectUrlSafely(objectUrl);
      if (img.naturalWidth <= 0 || img.naturalHeight <= 0) {
        reject(new Error('Dimensi gambar tidak valid (0x0).'));
        return;
      }
      resolve(img);
    };

    img.onerror = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      revokeObjectUrlSafely(objectUrl);
      reject(
        new Error('Gagal membaca gambar di memori perangkat. Format mungkin korup atau tidak valid.'),
      );
    };

    img.src = objectUrl;
  });
}

/**
 * Converts an uploaded image File into a RAM-only in-memory canvas data URL,
 * revoking its temporary blob URL immediately on load and clearing the temporary canvas.
 */
export async function fileToRamImageDataUrl(
  file: File,
  maxDimension: number = 1440,
): Promise<{ dataUrl: string; width: number; height: number }> {
  const img = await loadImageWithImmediateRevoke(file);
  const natW = img.naturalWidth || img.width;
  const natH = img.naturalHeight || img.height;

  const ceiling = enforceImagePixelCeiling(natW, natH, maxDimension, true);
  if (!ceiling.safe) {
    throw new Error(ceiling.error ?? 'Resolusi gambar melebihi batas aman perangkat.');
  }

  const w = ceiling.targetWidth;
  const h = ceiling.targetHeight;

  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    canvas.width = 0;
    canvas.height = 0;
    throw new Error('Konteks Canvas tidak tersedia.');
  }

  ctx.drawImage(img, 0, 0, w, h);
  const mime = file.type === 'image/jpeg' ? 'image/jpeg' : 'image/png';
  const dataUrl =
    mime === 'image/jpeg' ? canvas.toDataURL('image/jpeg', 0.94) : canvas.toDataURL('image/png');

  // Clear temporary canvas bitmap memory immediately
  ctx.clearRect(0, 0, w, h);
  canvas.width = 0;
  canvas.height = 0;

  return { dataUrl, width: natW, height: natH };
}

/**
 * Explicitly wipes all references inside a VerificationResult object and revokes any blob URLs.
 */
export function wipeVerificationResultMemory(result: VerificationResult | null): void {
  rateLimiter.clearAllMemory();
  void terminateOcrWorker();

  if (!result) return;
  revokeObjectUrlSafely(result.imageUrl);
  revokeObjectUrlSafely(result.elaImageUrl);
  revokeAllTrackedObjectUrls();

  result.imageUrl = '';
  result.elaImageUrl = undefined;
  result.headline = '';
  result.summary = '';
  result.fileName = '';
  if (result.ocrReport) {
    result.ocrReport.snippet = undefined;
    result.ocrReport.referenceId = undefined;
    result.ocrReport.maskedAccount = undefined;
  }
  if (result.pdfInspection) {
    result.pdfInspection.textPreview = undefined;
    result.pdfInspection.uris = [];
  }
  if (result.docxInspection) {
    result.docxInspection.textPreview = undefined;
    result.docxInspection.uris = [];
  }
  if (result.apkInspection) {
    result.apkInspection.uris = [];
    result.apkInspection.dangerousPermissions = [];
    result.apkInspection.suspiciousKeywords = [];
  }
  if (result.qrisReport) {
    result.qrisReport.rawPayload = '';
  }
  result.receipt.maskedAccount = '';
  result.receipt.referenceId = '';
  result.receipt.recipientName = undefined;
}

export interface ZeroStorageAuditReport {
  localStorageKeys: string[];
  sessionStorageCount: number;
  activeBlobUrls: number;
  compliant: boolean;
}

/**
 * Ensures browser storage contains ZERO keys across both localStorage and sessionStorage.
 */
export function enforceZeroStoragePolicy(
  storageOverride?: {
    local?: Pick<Storage, 'length' | 'key' | 'getItem' | 'setItem' | 'removeItem' | 'clear'>;
    session?: Pick<Storage, 'length' | 'clear'>;
  },
): ZeroStorageAuditReport {
  const local =
    storageOverride?.local ??
    (typeof window !== 'undefined' ? window.localStorage : undefined);
  const session =
    storageOverride?.session ??
    (typeof window !== 'undefined' ? window.sessionStorage : undefined);

  try {
    if (session && session.length > 0) {
      session.clear();
    }
  } catch {
    // ignore storage access issues
  }

  const remainingKeys: string[] = [];
  try {
    if (local) {
      const keys: string[] = [];
      for (let i = 0; i < local.length; i++) {
        const k = local.key(i);
        if (k) keys.push(k);
      }
      for (const key of keys) {
        local.removeItem(key);
      }
      for (let i = 0; i < local.length; i++) {
        const k = local.key(i);
        if (k) remainingKeys.push(k);
      }
    }
  } catch {
    // ignore storage access issues
  }

  const sessionCount = session ? session.length : 0;
  const activeBlobUrls = getActiveTrackedObjectUrlCount();

  return {
    localStorageKeys: remainingKeys,
    sessionStorageCount: sessionCount,
    activeBlobUrls,
    compliant:
      sessionCount === 0 &&
      activeBlobUrls === 0 &&
      remainingKeys.length === 0,
  };
}
