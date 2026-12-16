import {
  enforceImagePixelCeiling,
  STAGE_TIMEOUT_MS,
  withStageTimeout,
} from '../security/resourceGuard';

export interface FftMoireReport {
  moireScore: number; // 0..1 normalized recapture likelihood score
  highFreqPeriodicRatio: number;
  peakProminence: number;
  edgeSharpness: number;
  isMoireDetected: boolean;
}

/**
 * In-place 1D Radix-2 Cooley-Tukey FFT.
 * Length n must be a power of 2 (e.g. 256).
 */
export function fft1d(re: Float64Array, im: Float64Array): void {
  const n = re.length;
  // Bit-reversal permutation
  let j = 0;
  for (let i = 0; i < n; i++) {
    if (i < j) {
      const tr = re[i];
      re[i] = re[j];
      re[j] = tr;
      const ti = im[i];
      im[i] = im[j];
      im[j] = ti;
    }
    let m = n >> 1;
    while (m >= 1 && j >= m) {
      j -= m;
      m >>= 1;
    }
    j += m;
  }

  // Butterfly stages
  for (let size = 2; size <= n; size <<= 1) {
    const half = size >> 1;
    const angleStep = (-2 * Math.PI) / size;
    const wMulRe = Math.cos(angleStep);
    const wMulIm = Math.sin(angleStep);

    for (let start = 0; start < n; start += size) {
      let wRe = 1;
      let wIm = 0;
      for (let k = 0; k < half; k++) {
        const evenIdx = start + k;
        const oddIdx = evenIdx + half;
        const tRe = wRe * re[oddIdx] - wIm * im[oddIdx];
        const tIm = wRe * im[oddIdx] + wIm * re[oddIdx];

        re[oddIdx] = re[evenIdx] - tRe;
        im[oddIdx] = im[evenIdx] - tIm;
        re[evenIdx] += tRe;
        im[evenIdx] += tIm;

        const nextWRe = wRe * wMulRe - wIm * wMulIm;
        wIm = wRe * wMulIm + wIm * wMulRe;
        wRe = nextWRe;
      }
    }
  }
}

/**
 * Layer 3: Pure 2D Radix-2 FFT Moire & Screen Recapture analyzer on a 256x256 grayscale patch.
 */
export function compute2dFftMoireMetrics(
  grayscale: Float64Array,
  size: number = 256,
): FftMoireReport {
  const total = size * size;
  const re = new Float64Array(total);
  const im = new Float64Array(total);

  // Compute mean & spatial Laplacian edge sharpness
  let sum = 0;
  for (let i = 0; i < total; i++) sum += grayscale[i];
  const mean = sum / total;

  let lapSumSq = 0;
  let lapCount = 0;
  for (let y = 1; y < size - 1; y++) {
    for (let x = 1; x < size - 1; x++) {
      const c = grayscale[y * size + x];
      const lap =
        grayscale[(y - 1) * size + x] +
        grayscale[(y + 1) * size + x] +
        grayscale[y * size + (x - 1)] +
        grayscale[y * size + (x + 1)] -
        4 * c;
      lapSumSq += lap * lap;
      lapCount++;
    }
  }
  const edgeSharpness = lapCount > 0 ? Math.sqrt(lapSumSq / lapCount) : 0;

  // Apply 2D Hann window on zero-centered intensities to avoid border cross artifacts
  const hann = new Float64Array(size);
  for (let i = 0; i < size; i++) {
    hann[i] = 0.5 * (1 - Math.cos((2 * Math.PI * i) / (size - 1)));
  }

  for (let y = 0; y < size; y++) {
    const wy = hann[y];
    for (let x = 0; x < size; x++) {
      re[y * size + x] = (grayscale[y * size + x] - mean) * wy * hann[x];
    }
  }

  // Row-wise 1D FFT
  const rowRe = new Float64Array(size);
  const rowIm = new Float64Array(size);
  for (let y = 0; y < size; y++) {
    const offset = y * size;
    rowRe.set(re.subarray(offset, offset + size));
    rowIm.fill(0);
    fft1d(rowRe, rowIm);
    re.set(rowRe, offset);
    im.set(rowIm, offset);
  }

  // Column-wise 1D FFT
  const colRe = new Float64Array(size);
  const colIm = new Float64Array(size);
  for (let x = 0; x < size; x++) {
    for (let y = 0; y < size; y++) {
      colRe[y] = re[y * size + x];
      colIm[y] = im[y * size + x];
    }
    fft1d(colRe, colIm);
    for (let y = 0; y < size; y++) {
      re[y * size + x] = colRe[y];
      im[y * size + x] = colIm[y];
    }
  }

  // Inspect shifted spectrum (excluding DC & horizontal/vertical axis ridges produced by receipt borders/text)
  const half = size >> 1;
  let totalAcEnergy = 0;
  let highBandPeriodicEnergy = 0;
  const highBandMags: number[] = [];

  for (let ky = 0; ky < size; ky++) {
    const sy = ky >= half ? ky - size : ky;
    for (let kx = 0; kx < size; kx++) {
      const sx = kx >= half ? kx - size : kx;
      const r = Math.hypot(sx, sy);
      if (r < 4) continue; // skip DC & very low frequency

      const mag = Math.hypot(re[ky * size + kx], im[ky * size + kx]);
      const energy = mag * mag;
      totalAcEnergy += energy;

      // High-frequency off-axis moire ring (46 <= r <= 118) well outside horizontal/vertical receipt text-line harmonics
      if (r >= 46 && r <= 118 && Math.abs(sx) >= 12 && Math.abs(sy) >= 12) {
        highBandMags.push(mag);
      }
    }
  }

  let peakProminence = 0;
  if (highBandMags.length > 16) {
    const sorted = [...highBandMags].sort((a, b) => a - b);
    const median = sorted[Math.floor(sorted.length * 0.5)] || 1e-6;
    const topPeak = sorted[sorted.length - 1] || 0;
    peakProminence = Number((topPeak / Math.max(median, 1e-6)).toFixed(2));

    // Sum energy of sharp spectral spikes exceeding 5x the band median (periodic moiré interference)
    const spikeThreshold = median * 5.0;
    for (const m of highBandMags) {
      if (m > spikeThreshold) {
        highBandPeriodicEnergy += m * m;
      }
    }
  }

  const highFreqPeriodicRatio = Number(
    (highBandPeriodicEnergy / Math.max(totalAcEnergy, 1e-6)).toFixed(4),
  );

  // Gate by highFreqPeriodicRatio so smooth/text-only digital screenshots do not false-positive
  const energyGate = Math.max(0, Math.min(1, highFreqPeriodicRatio / 0.012));
  const peakFactor = Math.max(0, Math.min(1, (peakProminence - 5.5) / 12)) * energyGate;
  const energyFactor = Math.max(0, Math.min(1, highFreqPeriodicRatio / 0.08));
  const moireScore = Number(
    Math.min(1, peakFactor * 0.6 + energyFactor * 0.4).toFixed(3),
  );

  const isMoireDetected =
    moireScore >= 0.42 && highFreqPeriodicRatio >= 0.012 && peakProminence >= 8.5;

  return {
    moireScore,
    highFreqPeriodicRatio,
    peakProminence,
    edgeSharpness: Number(edgeSharpness.toFixed(2)),
    isMoireDetected,
  };
}

/**
 * Loads an image onto a 256x256 center-cropped grayscale buffer and executes 2D Radix-2 FFT moiré detection.
 */
export async function run2dFftRecaptureAnalysis(
  imageUrl: string,
): Promise<FftMoireReport | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') {
    return null;
  }

  try {
    return await withStageTimeout(
      '2D FFT Recapture',
      async (signal) => {
        const img = await new Promise<HTMLImageElement>((resolve, reject) => {
          const el = new Image();
          el.crossOrigin = 'anonymous';
          el.onload = () => resolve(el);
          el.onerror = () => reject(new Error('Gagal memuat gambar untuk FFT 2D'));
          el.src = imageUrl;
        });
        if (signal.aborted) return null;

        const w = img.naturalWidth || img.width;
        const h = img.naturalHeight || img.height;
        const ceiling = enforceImagePixelCeiling(w, h, 256, true);
        if (!ceiling.safe) return null;

        const size = 256;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        if (!ctx) return null;

        // Center square crop (up to 80% of shortest edge) drawn into 256x256
        const cropDim = Math.max(64, Math.min(w, h) * 0.8);
        const sx = Math.max(0, (w - cropDim) / 2);
        const sy = Math.max(0, (h - cropDim) / 2);

        ctx.drawImage(img, sx, sy, cropDim, cropDim, 0, 0, size, size);
        const data = ctx.getImageData(0, 0, size, size).data;
        ctx.clearRect(0, 0, size, size);
        canvas.width = 0;
        canvas.height = 0;

        const grayscale = new Float64Array(size * size);
        for (let i = 0; i < size * size; i++) {
          const p = i * 4;
          grayscale[i] = 0.299 * data[p] + 0.587 * data[p + 1] + 0.114 * data[p + 2];
        }

        return compute2dFftMoireMetrics(grayscale, size);
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
