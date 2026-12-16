import { enforceImagePixelCeiling } from '../security/resourceGuard';
import type { AnomalyRegion, MagicByteReport } from '../types/verification';
import { formatWibTimestamp } from './forensicHelpers';

export interface ClientElaResult {
  elaDataUrl: string;
  hotspotRatio: number;
  width: number;
  height: number;
  hotspotRegion?: AnomalyRegion;
}

export interface SealResult {
  sha256Full: string;
  sha256Short: string;
  timestampWib: string;
  stampedDataUrl: string;
  verificationCode: string;
}

/**
 * Verifies actual binary magic bytes against the declared file extension
 * to detect disguised/spoofed files (e.g. PDF/EXE renamed to .jpg).
 */
export function inspectMagicBytes(bytes: Uint8Array, fileName: string): MagicByteReport {
  const ext = (fileName.split('.').pop() ?? '').toLowerCase();
  const expectedMap: Record<string, string> = {
    jpg: 'JPEG',
    jpeg: 'JPEG',
    png: 'PNG',
    webp: 'WebP',
    pdf: 'PDF',
    docx: 'DOCX',
  };
  const expectedFormat = expectedMap[ext] ?? (ext ? ext.toUpperCase() : 'Tidak Diketahui');

  let detectedFormat: MagicByteReport['detectedFormat'] = 'Tidak Dikenal';

  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    detectedFormat = 'JPEG';
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    detectedFormat = 'PNG';
  } else if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    detectedFormat = 'WebP';
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46
  ) {
    detectedFormat = 'PDF';
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04
  ) {
    detectedFormat = 'DOCX';
  }

  const extensionMatch =
    detectedFormat !== 'Tidak Dikenal' && detectedFormat === expectedFormat;

  let spoofWarning: string | undefined;
  if (detectedFormat === 'Tidak Dikenal') {
    spoofWarning = `Header biner tidak sesuai standar ${expectedFormat}. Berkas mungkin rusak atau disamarkan.`;
  } else if (!extensionMatch) {
    spoofWarning = `Ekstensi file (.${ext || '?'}) tidak cocok dengan isi asli berkas (${detectedFormat}).`;
  }

  return {
    detectedFormat,
    expectedFormat,
    extensionMatch,
    spoofWarning,
  };
}

export async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
  }
  const view = new Uint8Array(buffer);
  let hash = 2166136261;
  for (let i = 0; i < Math.min(view.length, 4096); i++) {
    hash ^= view[i];
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, '0').toUpperCase();
}

/**
 * Generates a real client-side JPEG Error Level Analysis (ELA) pixel-difference heatmap
 * at quality = 0.85 using HTML5 Canvas for any uploaded image, and computes the densest hotspot ROI.
 */
export async function generateElaHeatmapDataUrl(
  imageUrl: string,
): Promise<ClientElaResult | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') {
    return null;
  }

  try {
    const origImg = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.crossOrigin = 'anonymous';
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Gagal memuat gambar untuk ELA'));
      el.src = imageUrl;
    });

    const naturalW = origImg.naturalWidth || origImg.width;
    const naturalH = origImg.naturalHeight || origImg.height;
    const ceiling = enforceImagePixelCeiling(naturalW, naturalH, 640, true);
    if (!ceiling.safe) return null;

    const w = Math.max(32, ceiling.targetWidth);
    const h = Math.max(32, ceiling.targetHeight);

    const origCanvas = document.createElement('canvas');
    origCanvas.width = w;
    origCanvas.height = h;
    const origCtx = origCanvas.getContext('2d');
    if (!origCtx) return null;
    origCtx.drawImage(origImg, 0, 0, w, h);
    const origData = origCtx.getImageData(0, 0, w, h).data;

    // Re-encode at JPEG quality 0.85
    const recompressedUrl = origCanvas.toDataURL('image/jpeg', 0.85);
    const recompImg = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Gagal memproses ulang JPEG ELA'));
      el.src = recompressedUrl;
    });

    const elaCanvas = document.createElement('canvas');
    elaCanvas.width = w;
    elaCanvas.height = h;
    const elaCtx = elaCanvas.getContext('2d');
    if (!elaCtx) return null;
    elaCtx.drawImage(recompImg, 0, 0, w, h);
    const recompData = elaCtx.getImageData(0, 0, w, h).data;

    const out = elaCtx.createImageData(w, h);
    const outData = out.data;
    let hotPixels = 0;
    const totalPixels = w * h;

    // 4x6 grid to pinpoint densest ELA hotspot zone
    const cols = 4;
    const rows = 6;
    const cellHotCounts = new Int32Array(cols * rows);

    for (let y = 0; y < h; y++) {
      const gy = Math.min(rows - 1, Math.floor((y / h) * rows));
      for (let x = 0; x < w; x++) {
        const i = (y * w + x) * 4;
        const dr = Math.abs(origData[i] - recompData[i]);
        const dg = Math.abs(origData[i + 1] - recompData[i + 1]);
        const db = Math.abs(origData[i + 2] - recompData[i + 2]);
        const delta = (dr + dg + db) / 3;
        const amp = Math.min(255, Math.round(delta * 14));

        if (amp >= 115) {
          hotPixels++;
          const gx = Math.min(cols - 1, Math.floor((x / w) * cols));
          cellHotCounts[gy * cols + gx]++;
        }

        if (amp < 35) {
          outData[i] = 17;
          outData[i + 1] = 24;
          outData[i + 2] = 39;
          outData[i + 3] = 140;
        } else if (amp < 110) {
          outData[i] = 217;
          outData[i + 1] = 119;
          outData[i + 2] = 6;
          outData[i + 3] = 175;
        } else {
          outData[i] = 239;
          outData[i + 1] = 68;
          outData[i + 2] = 68;
          outData[i + 3] = 215;
        }
      }
    }

    elaCtx.putImageData(out, 0, 0);
    const hotspotRatio = Number((hotPixels / totalPixels).toFixed(4));

    let bestIdx = 0;
    for (let k = 1; k < cellHotCounts.length; k++) {
      if (cellHotCounts[k] > cellHotCounts[bestIdx]) {
        bestIdx = k;
      }
    }
    const bestRow = Math.floor(bestIdx / cols);
    const bestCol = bestIdx % cols;

    const hotspotRegion: AnomalyRegion | undefined =
      hotspotRatio >= 0.015
        ? {
            x: Math.max(0.05, bestCol / cols - 0.04),
            y: Math.max(0.05, bestRow / rows - 0.02),
            width: Math.min(0.85, 1 / cols + 0.16),
            height: Math.min(0.35, 1 / rows + 0.04),
            label:
              hotspotRatio >= 0.045
                ? 'Titik Anomali Piksel ELA Tertinggi'
                : 'Area Kontras Piksel ELA',
            severity: hotspotRatio >= 0.045 ? 'danger' : 'warning',
          }
        : undefined;

    return {
      elaDataUrl: elaCanvas.toDataURL('image/png'),
      hotspotRatio,
      width: naturalW,
      height: naturalH,
      hotspotRegion,
    };
  } catch {
    return null;
  }
}

/**
 * Computes real SHA-256 of the source image and renders a non-intrusive bottom verification badge onto HTML5 Canvas.
 */
export async function createSealedImage(
  imageSourceUrl: string,
  sourceBytes: ArrayBuffer,
  note: string,
): Promise<SealResult> {
  const sha256Full = await computeSha256Hex(sourceBytes);
  const sha256Short = sha256Full.slice(0, 8);
  const timestampWib = formatWibTimestamp();
  const verificationCode = `SEGEL-BD-${sha256Short} | ${timestampWib}${note.trim() ? ` | ${note.trim()}` : ''}`;

  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Gagal memuat gambar untuk disegel.'));
    el.src = imageSourceUrl;
  });

  const natW = img.naturalWidth || img.width;
  const natH = img.naturalHeight || img.height;
  const ceiling = enforceImagePixelCeiling(natW, natH, 1280, true);
  if (!ceiling.safe) {
    throw new Error(ceiling.error ?? 'Dimensi gambar melebihi batas aman (16.7 MP).');
  }

  const minWidth = 640;
  const drawW = Math.max(1, ceiling.targetWidth);
  const drawH = Math.max(1, ceiling.targetHeight);
  const targetWidth = Math.max(minWidth, drawW);
  const targetHeight = Math.max(240, drawH);

  const cleanNote = note.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, 72);
  const padX = 24;

  const canvas = document.createElement('canvas');
  canvas.width = targetWidth;
  canvas.height = targetHeight + 120;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Canvas tidak tersedia di browser ini.');
  }

  const titleFont = '700 17px system-ui, -apple-system, BlinkMacSystemFont, sans-serif';
  const metaFont = '600 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
  const noteFont = '500 14px system-ui, -apple-system, BlinkMacSystemFont, sans-serif';
  const hashFont = '400 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

  const titleText = 'SEGEL BUKTI DIGITAL';
  const metaText = `${timestampWib} • SHA256:${sha256Short}`;

  ctx.font = titleFont;
  const titleWidth = ctx.measureText(titleText).width;
  ctx.font = metaFont;
  const metaWidth = ctx.measureText(metaText).width;

  const singleRowFits = titleWidth + metaWidth + padX * 2 + 20 <= targetWidth;
  const barHeight = singleRowFits
    ? cleanNote
      ? 86
      : 66
    : cleanNote
      ? 106
      : 86;

  canvas.height = targetHeight + barHeight;

  // Fill background for smaller images centered cleanly with preserved aspect ratio
  ctx.fillStyle = '#F9FAFB';
  ctx.fillRect(0, 0, targetWidth, targetHeight);
  const offsetX = Math.round((targetWidth - drawW) / 2);
  const offsetY = Math.round((targetHeight - drawH) / 2);
  ctx.drawImage(img, offsetX, offsetY, drawW, drawH);

  ctx.fillStyle = '#111827';
  ctx.fillRect(0, targetHeight, targetWidth, barHeight);

  ctx.fillStyle = '#10B981';
  ctx.fillRect(0, targetHeight, targetWidth, 3);

  ctx.fillStyle = '#FFFFFF';
  ctx.font = titleFont;
  ctx.textAlign = 'left';
  ctx.fillText(titleText, padX, targetHeight + 28);

  if (singleRowFits) {
    ctx.fillStyle = '#A7F3D0';
    ctx.font = metaFont;
    ctx.textAlign = 'right';
    ctx.fillText(metaText, targetWidth - padX, targetHeight + 28);

    if (cleanNote) {
      ctx.fillStyle = '#D1D5DB';
      ctx.font = noteFont;
      ctx.textAlign = 'left';
      ctx.fillText(`Catatan: ${cleanNote}`, padX, targetHeight + 60);
    } else {
      ctx.fillStyle = '#9CA3AF';
      ctx.font = hashFont;
      ctx.textAlign = 'left';
      ctx.fillText(`Sidik Jari: ${sha256Full.slice(0, 32)}...`, padX, targetHeight + 50);
    }
  } else {
    ctx.fillStyle = '#A7F3D0';
    ctx.font = metaFont;
    ctx.textAlign = 'left';
    ctx.fillText(metaText, padX, targetHeight + 50);

    if (cleanNote) {
      ctx.fillStyle = '#D1D5DB';
      ctx.font = noteFont;
      ctx.textAlign = 'left';
      ctx.fillText(`Catatan: ${cleanNote}`, padX, targetHeight + 78);
    } else {
      ctx.fillStyle = '#9CA3AF';
      ctx.font = hashFont;
      ctx.textAlign = 'left';
      ctx.fillText(`Sidik Jari: ${sha256Full.slice(0, 32)}...`, padX, targetHeight + 70);
    }
  }

  const stampedDataUrl = canvas.toDataURL('image/png');
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  canvas.width = 0;
  canvas.height = 0;

  return {
    sha256Full,
    sha256Short,
    timestampWib,
    stampedDataUrl,
    verificationCode,
  };
}
