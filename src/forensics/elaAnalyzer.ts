import {
  enforceImagePixelCeiling,
  STAGE_TIMEOUT_MS,
  withStageTimeout,
} from '../security/resourceGuard';
import type { AnomalyRegion } from '../types/verification';

export interface BlockZScoreResult {
  zScores: number[];
  medianMean: number;
  sigmaMad: number;
  maxZScore: number;
  anomalousBlockIndices: number[]; // Z > 3.5
  elevatedBlockIndices: number[]; // 2.0 < Z <= 3.5
}

export interface ElaZScoreReport {
  elaDataUrl: string;
  hotspotRatio: number;
  maxZScore: number;
  anomalousBlockCount: number;
  width: number;
  height: number;
  hotspotRegions: AnomalyRegion[];
}

function medianOf(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

/**
 * Pure statistical Z-Score computation over a 16x16 grid of block error means
 * using Median and Median Absolute Deviation (MAD): Z = (mu_block - mu_median) / sigma_mad.
 */
export function computeBlockZScores(blockMeans: number[]): BlockZScoreResult {
  const medianMean = medianOf(blockMeans);
  const absDevs = blockMeans.map((m) => Math.abs(m - medianMean));
  const mad = medianOf(absDevs);
  // 1.4826 scales MAD to normal std-dev; floor of 0.8 avoids zero-division on uniform digital backgrounds
  const sigmaMad = Math.max(0.8, 1.4826 * mad);

  const zScores = blockMeans.map((m) => Number(((m - medianMean) / sigmaMad).toFixed(2)));
  const maxZScore = zScores.length > 0 ? Math.max(...zScores) : 0;

  const anomalousBlockIndices: number[] = [];
  const elevatedBlockIndices: number[] = [];

  zScores.forEach((z, idx) => {
    if (z >= 3.5) {
      anomalousBlockIndices.push(idx);
    } else if (z >= 2.2) {
      elevatedBlockIndices.push(idx);
    }
  });

  return {
    zScores,
    medianMean: Number(medianMean.toFixed(2)),
    sigmaMad: Number(sigmaMad.toFixed(2)),
    maxZScore: Number(maxZScore.toFixed(2)),
    anomalousBlockIndices,
    elevatedBlockIndices,
  };
}

async function loadImageDataFromDataUrl(
  dataUrl: string,
  w: number,
  h: number,
): Promise<Uint8ClampedArray> {
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Gagal decode gambar ELA'));
    el.src = dataUrl;
  });
  const c = document.createElement('canvas');
  c.width = w;
  c.height = h;
  const ctx = c.getContext('2d');
  if (!ctx) throw new Error('Canvas context tidak tersedia');
  ctx.drawImage(img, 0, 0, w, h);
  return ctx.getImageData(0, 0, w, h).data;
}

/**
 * Layer 4: Dual-Quality (q=0.90 & q=0.85) Statistical Z-Score JPEG ELA & Patch-Cover Analyzer.
 */
export async function runZScoreElaAnalysis(
  imageUrl: string,
): Promise<ElaZScoreReport | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') {
    return null;
  }

  try {
    return await withStageTimeout(
      'ELA Analyzer',
      async (signal) => {
        const origImg = await new Promise<HTMLImageElement>((resolve, reject) => {
          const el = new Image();
          el.crossOrigin = 'anonymous';
          el.onload = () => resolve(el);
          el.onerror = () => reject(new Error('Gagal memuat gambar untuk ELA'));
          el.src = imageUrl;
        });
        if (signal.aborted) return null;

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

    // Re-encode at both quality = 0.90 and quality = 0.85
    const [data90, data85] = await Promise.all([
      loadImageDataFromDataUrl(origCanvas.toDataURL('image/jpeg', 0.9), w, h),
      loadImageDataFromDataUrl(origCanvas.toDataURL('image/jpeg', 0.85), w, h),
    ]);

    const gridCols = 16;
    const gridRows = 16;
    const blockSums = new Float64Array(gridCols * gridRows);
    const blockCounts = new Int32Array(gridCols * gridRows);

    const pixelDeltas = new Float32Array(w * h);
    let hotPixels = 0;

    for (let y = 0; y < h; y++) {
      const gy = Math.min(gridRows - 1, Math.floor((y / h) * gridRows));
      for (let x = 0; x < w; x++) {
        const px = y * w + x;
        const i = px * 4;

        // Weighted dual-quality residual error
        const d90 =
          (Math.abs(origData[i] - data90[i]) +
            Math.abs(origData[i + 1] - data90[i + 1]) +
            Math.abs(origData[i + 2] - data90[i + 2])) /
          3;
        const d85 =
          (Math.abs(origData[i] - data85[i]) +
            Math.abs(origData[i + 1] - data85[i + 1]) +
            Math.abs(origData[i + 2] - data85[i + 2])) /
          3;

        const delta = d90 * 0.45 + d85 * 0.55;
        pixelDeltas[px] = delta;

        const gx = Math.min(gridCols - 1, Math.floor((x / w) * gridCols));
        const bIdx = gy * gridCols + gx;
        blockSums[bIdx] += delta;
        blockCounts[bIdx]++;

        if (delta * 14 >= 115) {
          hotPixels++;
        }
      }
    }

    const blockMeans: number[] = [];
    for (let k = 0; k < gridCols * gridRows; k++) {
      blockMeans.push(blockCounts[k] > 0 ? blockSums[k] / blockCounts[k] : 0);
    }
    const zStats = computeBlockZScores(blockMeans);

    // Render ELA Heatmap with Statistical Block Boost for Z >= 3.5 hotspots
    const elaCanvas = document.createElement('canvas');
    elaCanvas.width = w;
    elaCanvas.height = h;
    const elaCtx = elaCanvas.getContext('2d');
    if (!elaCtx) return null;
    const out = elaCtx.createImageData(w, h);
    const outData = out.data;

    for (let y = 0; y < h; y++) {
      const gy = Math.min(gridRows - 1, Math.floor((y / h) * gridRows));
      for (let x = 0; x < w; x++) {
        const px = y * w + x;
        const i = px * 4;
        const gx = Math.min(gridCols - 1, Math.floor((x / w) * gridCols));
        const z = zStats.zScores[gy * gridCols + gx];
        const amp = Math.min(255, Math.round(pixelDeltas[px] * 14));

        if (z >= 3.5 && amp >= 22) {
          outData[i] = 239;
          outData[i + 1] = 68;
          outData[i + 2] = 68;
          outData[i + 3] = 225;
        } else if (amp < 35) {
          outData[i] = 17;
          outData[i + 1] = 24;
          outData[i + 2] = 39;
          outData[i + 3] = 135;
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

    // Convert top statistical anomaly block(s) into normalized ROI boxes
    const hotspotRegions: AnomalyRegion[] = [];
    if (zStats.anomalousBlockIndices.length > 0) {
      let topIdx = zStats.anomalousBlockIndices[0];
      for (const idx of zStats.anomalousBlockIndices) {
        if (zStats.zScores[idx] > zStats.zScores[topIdx]) topIdx = idx;
      }
      const r = Math.floor(topIdx / gridCols);
      const c = topIdx % gridCols;
      hotspotRegions.push({
        x: Math.max(0.04, c / gridCols - 0.06),
        y: Math.max(0.04, r / gridRows - 0.03),
        width: Math.min(0.85, 3 / gridCols),
        height: Math.min(0.4, 2 / gridRows),
        label: `Anomali ELA Z=${zStats.zScores[topIdx].toFixed(1)}σ`,
        severity: 'danger',
      });
    }

        return {
          elaDataUrl: elaCanvas.toDataURL('image/png'),
          hotspotRatio: Number((hotPixels / (w * h)).toFixed(4)),
          maxZScore: zStats.maxZScore,
          anomalousBlockCount: zStats.anomalousBlockIndices.length,
          width: naturalW,
          height: naturalH,
          hotspotRegions,
        };
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
