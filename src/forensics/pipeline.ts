import { detectInstitutionFromText } from '../constants/banks';
import { inspectFileIntakeGuard } from '../security/fileIntakeGuard';
import { rateLimiter } from '../security/rateLimiter';
import type {
  AnomalyRegion,
  ApkInspectionReport,
  CheckSignal,
  DocxInspectionReport,
  MagicByteReport,
  PdfInspectionReport,
  QrisReport,
  TechnicalEvidence,
  VerificationResult,
  VerdictType,
} from '../types/verification';
import { computeSha256Hex } from '../utils/canvasForensics';
import {
  formatFileSize,
  formatRupiah,
  formatWibTimestamp,
} from '../utils/forensicHelpers';
import { fileToRamImageDataUrl, zeroizeBuffer } from '../utils/memoryGuard';
import { evaluateScamRadar } from '../utils/scamRadar';
import { scanBinaryAndProvenanceAsync } from './binaryScanner';
import { parseApkDocument, parseDocxDocument, parsePdfDocument } from './docInspector';
import { runZScoreElaAnalysis } from './elaAnalyzer';
import { type FftMoireReport, run2dFftRecaptureAnalysis } from './fftRecapture';
import { analyzeExifAndTimeline, type ExtendedMetadataReport } from './metadataAnalyzer';
import { type ExtendedOcrReport, runOcrVerifier } from './ocrVerifier';
import { analyzeQrFromImageUrl } from './qrisAnalyzer';
import { detectChatRecompression } from './whatsappDetector';

export class SvgBlockedError extends Error {
  public readonly title: string;
  public readonly body: string;

  constructor(title: string, body: string) {
    super(`${title}: ${body}`);
    this.name = 'SvgBlockedError';
    this.title = title;
    this.body = body;
  }
}

export interface ForensicEvaluatorInput {
  magicByteInfo: MagicByteReport;
  trailingBytesAfterEoi: number | null;
  hasTrailingAnomaly: boolean;
  detectedAiTrace: string | null;
  detectedEditor: string | null;
  hasOpticalCameraTags: boolean;
  opticalCameraTags: string[];
  cameraLabel: string | null;
  hasTimelineAnomaly: boolean;
  timelineDivergenceMinutes: number | null;
  timelineWarning?: string;
  fftReport: FftMoireReport | null;
  elaReport: {
    maxZScore: number;
    anomalousBlockCount: number;
    hotspotRatio: number;
  } | null;
  ocrReport: Pick<
    ExtendedOcrReport,
    'status' | 'nominal' | 'total' | 'rgbPatch' | 'baselineAlignment'
  >;
  qrisReport: QrisReport | null;
  pdfInspection?: PdfInspectionReport;
  docxInspection?: DocxInspectionReport;
  apkInspection?: ApkInspectionReport;
  isDocx?: boolean;
  isApk?: boolean;
  isCamouflagedApk?: boolean;
  isRecaptureHint?: boolean;
  staleOrCropped?: boolean;
}

export interface WeightedVerdictOutput {
  verdict: VerdictType;
  verdictBadge: string;
  headline: string;
  summary: string;
  riskScore: number;
  hardOverrides: string[];
  recaptureSignals: string[];
  technicalEvidence: TechnicalEvidence;
}

/**
 * Pure deterministic weighted scoring + hard-override verdict engine across all 7 forensic layers.
 */
export function computeWeightedForensicVerdict(
  input: ForensicEvaluatorInput,
): WeightedVerdictOutput {
  const hardOverrides: string[] = [];
  const recaptureSignals: string[] = [];
  let riskScore = 0;

  if (!input.magicByteInfo.extensionMatch) {
    hardOverrides.push(
      `Ekstensi file tidak cocok biner asli (${input.magicByteInfo.detectedFormat})`,
    );
    riskScore += 45;
  }

  if (input.isApk || input.apkInspection?.hasSuspiciousSignals) {
    const permCount = input.apkInspection?.dangerousPermissions.length ?? 0;
    hardOverrides.push(
      permCount > 0
        ? `File APK berbahaya terdeteksi (${permCount} izin sensitif: ${input.apkInspection?.dangerousPermissions.slice(0, 2).join(', ')})`
        : 'File aplikasi Android (.apk) berisiko tinggi dikirim sebagai dokumen/bukti',
    );
    riskScore += 65;
  }

  const guardWarning =
    input.apkInspection?.guardWarning ??
    input.docxInspection?.guardWarning ??
    input.pdfInspection?.guardWarning;
  if (guardWarning) {
    hardOverrides.push(guardWarning);
    riskScore += 45;
  }

  if (input.detectedAiTrace) {
    hardOverrides.push(`Jejak provenance AI (${input.detectedAiTrace})`);
    riskScore += 55;
  }

  if (input.detectedEditor) {
    hardOverrides.push(`Jejak aplikasi edit (${input.detectedEditor})`);
    riskScore += 45;
  }

  if (input.qrisReport?.kind === 'qris' && input.qrisReport.crcValid === false) {
    hardOverrides.push(
      `Checksum CRC-16 QRIS gagal (${input.qrisReport.crcActual ?? '?'} ≠ ${input.qrisReport.crcExpected ?? '?'})`,
    );
    riskScore += 50;
  }

  if (input.qrisReport?.isSuspiciousUrl) {
    hardOverrides.push('QR mengarah ke URL eksternal mencurigakan (Quishing)');
    riskScore += 50;
  }

  if (input.ocrReport.status === 'mismatch') {
    hardOverrides.push(
      `Ketidaksesuaian aritmatika nominal (${formatRupiah(input.ocrReport.nominal ?? 0)} vs ${formatRupiah(input.ocrReport.total ?? 0)})`,
    );
    riskScore += 45;
  }

  if (input.ocrReport.rgbPatch?.hasPatchAnomaly) {
    hardOverrides.push(
      `Tambalan RGB area angka (ΔRGB ${input.ocrReport.rgbPatch.maxDeltaRgb.toFixed(1)})`,
    );
    riskScore += 40;
  }

  if (input.ocrReport.baselineAlignment && !input.ocrReport.baselineAlignment.isAligned) {
    hardOverrides.push(
      `Baseline teks nominal miring (|Δy| ${input.ocrReport.baselineAlignment.maxDeltaYPx.toFixed(1)}px)`,
    );
    riskScore += 35;
  }

  if (input.pdfInspection?.hasSuspiciousUri || input.docxInspection?.hasSuspiciousSignals) {
    hardOverrides.push(
      `Dokumen ${input.isDocx ? 'DOCX' : 'PDF'} memuat tautan atau sinyal tidak resmi`,
    );
    riskScore += 45;
  }

  const elaHighWithCorroboration = Boolean(
    input.elaReport &&
      input.elaReport.maxZScore >= 4.2 &&
      input.elaReport.anomalousBlockCount >= 2 &&
      (input.hasTimelineAnomaly ||
        Boolean(input.detectedEditor) ||
        input.ocrReport.status === 'mismatch' ||
        Boolean(input.ocrReport.rgbPatch?.hasPatchAnomaly) ||
        input.elaReport.hotspotRatio >= 0.045),
  );

  if (elaHighWithCorroboration && input.elaReport) {
    hardOverrides.push(
      `Anomali statistik ELA (Z=${input.elaReport.maxZScore.toFixed(1)}σ, ${input.elaReport.anomalousBlockCount} blok)`,
    );
    riskScore += 30;
  } else if (input.elaReport && input.elaReport.maxZScore >= 3.5) {
    riskScore += Math.min(18, Math.round(input.elaReport.maxZScore * 2));
  }

  if (
    input.hasTrailingAnomaly &&
    (input.detectedEditor ||
      input.hasTimelineAnomaly ||
      (input.elaReport && input.elaReport.maxZScore >= 3.5))
  ) {
    hardOverrides.push(
      `Anomali trailing JPEG EOI (${input.trailingBytesAfterEoi ?? 0} byte tambahan)`,
    );
    riskScore += 25;
  } else if (input.hasTrailingAnomaly) {
    riskScore += 15;
  }

  // Physical recapture & chronology signals
  if (input.hasOpticalCameraTags) {
    recaptureSignals.push(
      `EXIF optik kamera (${input.opticalCameraTags.slice(0, 3).join(', ')})`,
    );
    riskScore += 30;
  } else if (input.isRecaptureHint) {
    recaptureSignals.push('Indikasi foto ulang layar perangkat lain');
    riskScore += 25;
  }

  if (input.fftReport?.isMoireDetected) {
    recaptureSignals.push(
      `Pola kisi moiré FFT 2D (${Math.round(input.fftReport.moireScore * 100)}%, puncak ${input.fftReport.peakProminence.toFixed(1)}x)`,
    );
    riskScore += 28;
  } else if (input.fftReport && input.fftReport.moireScore >= 0.25) {
    riskScore += Math.round(input.fftReport.moireScore * 15);
  }

  if (input.hasTimelineAnomaly) {
    recaptureSignals.push(
      input.timelineWarning ??
        `Selisih kronologi metadata (${input.timelineDivergenceMinutes ?? '?'} mnt)`,
    );
    riskScore += 20;
  }

  if (input.staleOrCropped) {
    recaptureSignals.push('Berkas berusia >24 jam atau rasio gambar terpotong');
    riskScore += 15;
  }

  if (hardOverrides.length > 0) {
    riskScore = Math.max(riskScore, 75);
  }
  riskScore = Math.max(0, Math.min(100, riskScore));

  // Verdict mapping
  let verdict: VerdictType = 'AMAN';
  let verdictBadge = 'TERLIHAT ASLI';
  let headline = 'Tidak Ditemukan Tanda Editan';
  let summary =
    'Tangkapan layar dan hitungan angkanya cocok. Tetap pastikan uangnya sudah masuk di mutasi rekening kamu sebelum kirim barang atau serahkan kunci.';

  if (hardOverrides.length > 0) {
    verdict = 'TERDETEKSI_EDITAN';
    if (input.isCamouflagedApk) {
      verdictBadge = 'BERBAHAYA • APK MENYAMAR';
      headline = 'File Ini Aplikasi Berbahaya (.apk) yang Disamarkan!';
      summary =
        'Hati-hati! File ini memakai nama gambar/dokumen tapi isinya aplikasi Android (.apk) yang bisa mencuri OTP m-Banking. Segera hapus dan jangan di-install.';
    } else if (!input.magicByteInfo.extensionMatch) {
      verdictBadge = 'BERKAS MENCURIGAKAN';
      headline = 'Jenis File Asli Tidak Cocok dengan Namanya';
      summary =
        input.magicByteInfo.spoofWarning ??
        'File ini kemungkinan sengaja diubah ekstensinya untuk mengelabui kamu. Jangan kirim barang atau serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    } else if (input.isApk || input.apkInspection?.hasSuspiciousSignals) {
      verdictBadge = 'BAHAYA • JANGAN DIBUKA / DI-INSTALL';
      headline = 'File Ini Berpotensi Mencuri Data & Saldo M-Banking';
      summary =
        input.apkInspection?.dangerousPermissions.length
          ? `Aplikasi Android ini meminta izin sensitif (${input.apkInspection.dangerousPermissions.slice(0, 3).join(', ')}). Segera hapus file ini dari WhatsApp dan jangan pernah install.`
          : 'Segera hapus file ini dari WhatsApp. Jangan pernah install aplikasi (.apk) dari undangan nikah, resi paket, maupun surat tilang yang dikirim lewat chat.';
    } else if (input.qrisReport?.kind === 'qris' && input.qrisReport.crcValid === false) {
      verdictBadge = 'QRIS TERDETEKSI UBAHAN';
      headline = 'Kode QRIS Tidak Valid — Kemungkinan Sudah Diubah';
      summary =
        input.qrisReport.warning ??
        'Kode QRIS gagal melewati pemeriksaan keaslian. Jangan transfer atau kirim barang sebelum cek mutasi resmi.';
    } else if (input.qrisReport?.isSuspiciousUrl) {
      verdictBadge = 'WASPADA • LINK QR MENCURIGAKAN';
      headline = 'Kode QR Mengarah ke Link Mencurigakan';
      summary =
        input.qrisReport.warning ??
        'Kode QR ini bukan QRIS pembayaran resmi. Jangan buka link yang muncul.';
    } else if (input.pdfInspection?.hasSuspiciousUri || input.docxInspection?.hasSuspiciousSignals) {
      verdictBadge = `BAHAYA • DOKUMEN ${input.isDocx ? 'DOCX' : 'PDF'} JEBAKAN`;
      headline = `Dokumen ${input.isDocx ? 'DOCX' : 'PDF'} Memuat Link atau Tanda Tidak Resmi`;
      summary =
        'Ditemukan link eksternal atau tanda pembuat tidak resmi. Waspadai modus surat tilang/pajak/tagihan palsu di WhatsApp.';
    } else if (input.detectedAiTrace) {
      verdictBadge = 'TERDETEKSI AI / SYNTHID';
      headline = `Terdeteksi Tanda Buatan AI (${input.detectedAiTrace})`;
      summary =
        'File ini membawa tanda pengenal AI (seperti SynthID, C2PA, atau generator gambar AI). Jangan kirim barang atau serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    } else if (input.ocrReport.status === 'mismatch' || input.ocrReport.rgbPatch?.hasPatchAnomaly) {
      verdictBadge = 'HATI-HATI • TERDETEKSI EDITAN';
      headline = 'Ditemukan Tanda Bekas Editan pada Bukti Ini';
      summary =
        'Angka nominal tidak cocok atau ada tambalan warna di sekitar angka transfer. Jangan kirim barang atau serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    } else if (input.detectedEditor) {
      verdictBadge = 'HATI-HATI • TERDETEKSI EDITAN';
      headline = `Ditemukan Tanda Bekas Editan (${input.detectedEditor})`;
      summary =
        'File ini terdeteksi pernah dibuka atau diubah dengan aplikasi edit gambar. Jangan kirim barang atau serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    } else {
      verdictBadge = 'HATI-HATI • TERDETEKSI EDITAN';
      headline = 'Ditemukan Tanda Bekas Editan pada Bukti Ini';
      summary =
        'Jangan transfer balik uang kembalian, jangan kirim barang, dan jangan serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    }
  } else if (recaptureSignals.length > 0) {
    verdict = 'PERLU_CEK_MUTASI';
    verdictBadge = 'FOTO DARI LAYAR HP LAIN';
    if (input.hasOpticalCameraTags || input.fftReport?.isMoireDetected || input.isRecaptureHint) {
      headline = 'Ini Bukan Screenshot Asli, Melainkan Foto Layar';
      summary =
        'Penipu sering mengedit struk di satu HP lalu memotret layarnya pakai HP lain agar jejak editannya hilang. Jangan kirim barang atau serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    } else {
      headline = 'Bukti Terlihat Lama atau Terpotong — Cek Mutasi Dulu';
      summary =
        'Tanggal file atau ukuran gambar tampak tidak utuh. Jangan kirim barang atau serahkan kunci/tanda jadi sebelum dana benar-benar masuk di mutasi rekening resmi.';
    }
  }

  let qrisCrcValid: boolean | null = null;
  let qrisCrcDetail: string | undefined;
  if (input.qrisReport?.kind === 'qris') {
    qrisCrcValid = input.qrisReport.crcValid ?? null;
    if (input.qrisReport.crcActual && input.qrisReport.crcExpected) {
      qrisCrcDetail =
        qrisCrcValid === true
          ? `CRC ${input.qrisReport.crcActual} cocok`
          : `Aktual ${input.qrisReport.crcActual} ≠ ${input.qrisReport.crcExpected}`;
    }
  }

  const technicalEvidence: TechnicalEvidence = {
    riskScore,
    hardOverrides,
    recaptureSignals,
    elaZScoreMax: input.elaReport ? input.elaReport.maxZScore : null,
    elaAnomalousBlocks: input.elaReport ? input.elaReport.anomalousBlockCount : null,
    fftMoireScore: input.fftReport ? input.fftReport.moireScore : null,
    fftPeakProminence: input.fftReport ? input.fftReport.peakProminence : null,
    rgbPatchMaxDelta:
      typeof input.ocrReport.rgbPatch?.maxDeltaRgb === 'number'
        ? input.ocrReport.rgbPatch.maxDeltaRgb
        : null,
    baselineMaxDeltaPx:
      typeof input.ocrReport.baselineAlignment?.maxDeltaYPx === 'number'
        ? input.ocrReport.baselineAlignment.maxDeltaYPx
        : null,
    exifTimelineDeltaMin: input.timelineDivergenceMinutes,
    opticalCameraTags: input.opticalCameraTags,
    trailingBytesAfterEoi: input.trailingBytesAfterEoi,
    qrisCrcValid,
    qrisCrcDetail,
  };

  return {
    verdict,
    verdictBadge,
    headline,
    summary,
    riskScore,
    hardOverrides,
    recaptureSignals,
    technicalEvidence,
  };
}

function buildThreeSignals(params: {
  magicByteInfo: MagicByteReport;
  isRecapture: boolean;
  cameraLabel: string | null;
  fftReport: FftMoireReport | null;
  detectedAiTrace: string | null;
  effectiveEditor: string | null;
  pdfInspection?: PdfInspectionReport;
  docxInspection?: DocxInspectionReport;
  apkInspection?: ApkInspectionReport;
  isApk?: boolean;
  qrisReport: QrisReport | null;
  ocrReport: ExtendedOcrReport;
}): CheckSignal[] {
  const {
    magicByteInfo,
    isRecapture,
    cameraLabel,
    fftReport,
    detectedAiTrace,
    effectiveEditor,
    pdfInspection,
    docxInspection,
    apkInspection,
    isApk,
    qrisReport,
    ocrReport,
  } = params;

  const captureSignal: CheckSignal = !magicByteInfo.extensionMatch
    ? {
        id: 'capture_source',
        label: 'Jenis File',
        status: 'danger',
        valueLabel: 'Nama File Tidak Cocok Isinya',
        explanation:
          magicByteInfo.spoofWarning ??
          'Format asli file berbeda dari nama ekstensinya. Bisa jadi sengaja disamarkan.',
      }
    : isApk
      ? {
          id: 'capture_source',
          label: 'Jenis File',
          status: 'danger',
          valueLabel: 'Aplikasi Android (.apk)',
          explanation:
            'Ini file aplikasi untuk HP Android, bukan foto atau bukti transfer bank.',
        }
      : isRecapture || fftReport?.isMoireDetected
        ? {
            id: 'capture_source',
            label: 'Asal Gambar',
            status: 'warning',
            valueLabel: 'Foto dari Layar HP Lain',
            explanation: `Terlihat tanda ${cameraLabel ? `foto kamera (${cameraLabel})` : 'pola garis layar HP lain'}. Jangan langsung percaya—cek mutasi rekening kamu dulu.`,
          }
        : {
            id: 'capture_source',
            label: 'Asal Gambar',
            status: 'clean',
            valueLabel: `Tangkapan Layar Langsung (${magicByteInfo.detectedFormat})`,
            explanation:
              'Bukan foto ulang layar HP lain dan isi file sesuai dengan format aslinya.',
          };

  const editorSignal: CheckSignal = detectedAiTrace
    ? {
        id: 'editor_trace',
        label: 'Tanda Aplikasi Edit / AI (SynthID & C2PA)',
        status: 'danger',
        valueLabel: `Terdeteksi ${detectedAiTrace}`,
        explanation:
          'File ini membawa tanda pengenal AI (seperti SynthID Google, C2PA, atau pembuat gambar AI).',
      }
    : effectiveEditor
      ? {
          id: 'editor_trace',
          label: 'Tanda Aplikasi Edit / AI (SynthID & C2PA)',
          status: 'danger',
          valueLabel: `Terdeteksi ${effectiveEditor}`,
          explanation: `Ada jejak aplikasi edit (${effectiveEditor}) di dalam file. Waspadai perubahan angka nominal.`,
        }
      : ocrReport.rgbPatch?.hasPatchAnomaly
        ? {
            id: 'editor_trace',
            label: 'Tanda Aplikasi Edit / AI (SynthID & C2PA)',
            status: 'danger',
            valueLabel: 'Ada Tambalan Warna di Sekitar Angka',
            explanation:
              'Warna latar di belakang angka nominal terlihat belang dengan area sekitarnya.',
          }
        : {
            id: 'editor_trace',
            label: 'Tanda Aplikasi Edit / AI (SynthID & C2PA)',
            status: 'clean',
            valueLabel: 'Tidak Ditemukan Jejak Edit / AI',
            explanation:
              'Tidak ditemukan tanda Canva, Photoshop, SynthID, C2PA, maupun pembuat gambar AI di dalam file.',
          };

  const arithmeticSignal: CheckSignal =
    isApk || apkInspection?.hasSuspiciousSignals
      ? {
          id: 'arithmetic',
          label: 'Keamanan File Aplikasi',
          status: 'danger',
          valueLabel: apkInspection?.dangerousPermissions.length
            ? `${apkInspection.dangerousPermissions.length} Izin Berbahaya Terdeteksi`
            : 'Berisiko Mencuri OTP m-Banking',
          explanation:
            apkInspection?.guardWarning ??
            'Aplikasi ini meminta akses sensitif (SMS/Aksesibilitas) atau memuat kode mencurigakan. Jangan dipasang!',
        }
      : pdfInspection?.hasSuspiciousUri || docxInspection?.hasSuspiciousSignals
        ? {
            id: 'arithmetic',
            label: 'Isi & Link di Dokumen',
            status: 'danger',
            valueLabel: `Ada ${(pdfInspection?.uris.length ?? 0) + (docxInspection?.uris.length ?? 0)} Link / Tanda Mencurigakan`,
            explanation:
              pdfInspection?.guardWarning ??
              docxInspection?.guardWarning ??
              'Dokumen ini memuat link luar atau dibuat bukan dari sistem resmi. Jangan klik link di dalamnya.',
          }
        : qrisReport?.kind === 'qris' && qrisReport.crcValid === false
          ? {
              id: 'arithmetic',
              label: 'Keaslian Kode QRIS',
              status: 'danger',
              valueLabel: 'Kode QRIS Tidak Valid',
              explanation:
                qrisReport.warning ??
                'Kode QRIS ini tidak cocok hitungannya—kemungkinan sudah diubah.',
            }
          : qrisReport?.isSuspiciousUrl
            ? {
                id: 'arithmetic',
                label: 'Keamanan Kode QR',
                status: 'danger',
                valueLabel: 'QR Mengarah ke Link Mencurigakan',
                explanation:
                  qrisReport.warning ?? 'Kode QR ini bukan QRIS pembayaran resmi. Jangan buka link yang muncul.',
              }
            : ocrReport.status === 'mismatch'
              ? {
                  id: 'arithmetic',
                  label: 'Hitungan Angka di Struk',
                  status: 'danger',
                  valueLabel: `Angka Tidak Cocok (${formatRupiah(ocrReport.nominal ?? 0)} vs ${formatRupiah(ocrReport.total ?? 0)})`,
                  explanation:
                    'Nominal transfer tidak sama dengan rincian dan total yang tertulis di struk.',
                }
              : ocrReport.status === 'matched'
                ? {
                    id: 'arithmetic',
                    label: qrisReport?.kind === 'qris' ? 'Hitungan Angka & QRIS' : 'Hitungan Angka di Struk',
                    status: 'clean',
                    valueLabel:
                      qrisReport?.kind === 'qris'
                        ? `Cocok (${formatRupiah(ocrReport.total ?? 0)} · QRIS Asli)`
                        : `Cocok (${formatRupiah(ocrReport.total ?? 0)})`,
                    explanation: qrisReport?.merchantName
                      ? `Kode QRIS valid untuk penerima "${qrisReport.merchantName}" (${qrisReport.merchantCity ?? 'ID'}).`
                      : 'Angka nominal, biaya admin, dan total akhir di struk sudah cocok.',
                  }
                : {
                    id: 'arithmetic',
                    label: 'Hitungan Angka di Struk',
                    status: effectiveEditor ? 'warning' : 'clean',
                    valueLabel: effectiveEditor
                      ? 'Wajib Cek Mutasi Bank'
                      : 'Cocokkan Nominal dengan Mutasi',
                    explanation: qrisReport?.merchantName
                      ? `QRIS terbaca untuk penerima "${qrisReport.merchantName}". Tetap pastikan uang masuk di rekening kamu.`
                      : 'Pemeriksaan gambar selesai. Tetap pastikan uang benar-benar masuk di mutasi rekening kamu.',
                  };

  return [captureSignal, editorSignal, arithmeticSignal];
}

/**
 * Runs the real 7-layer browser-side forensic pipeline on any uploaded file (100% RAM-only).
 */
export async function runForensicPipeline(
  file: File,
  onProgress?: (step: number) => void,
): Promise<VerificationResult> {
  const rateCheck = rateLimiter.checkRateLimit();
  if (!rateCheck.allowed) {
    throw new Error(rateCheck.reason ?? 'Batas frekuensi pemindaian tercapai.');
  }

  if (!rateLimiter.acquireMutex()) {
    throw new Error('Pemeriksaan berkas lain sedang berjalan. Mohon tunggu proses selesai.');
  }

  try {
    onProgress?.(1);
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);

    // Layer 0: Strict File-Intake Guard (SVG block, Camouflaged APK, RTLO filename check)
    const preIntake = inspectFileIntakeGuard(bytes, file);
    if (preIntake.svgInfo.isSvgOrXml) {
      zeroizeBuffer(bytes);
      throw new SvgBlockedError(
        preIntake.svgInfo.title ?? 'Format SVG Terdeteksi — Bukan Bukti Transfer Asli',
        preIntake.svgInfo.body ??
          'Bank dan e-wallet di Indonesia tidak pernah mengeluarkan bukti transfer berformat vektor (.svg).',
      );
    }

    const safeFileName = preIntake.fileNameInfo.cleanName || 'berkas_bukti';
    const sha256Full = await computeSha256Hex(buffer);
    const sha256Short = sha256Full.slice(0, 8);

    // In-RAM Duplicate File Short-Circuit: return cached result immediately without re-running OCR/FFT
    const cached = rateLimiter.getCachedResult(sha256Full);
    if (cached) {
      onProgress?.(2);
      onProgress?.(3);
      return {
        ...cached,
        id: `local-${Date.now()}`,
        checkedAtWib: formatWibTimestamp(),
        fileName: safeFileName,
      };
    }

    rateLimiter.recordScanStart();

    // Layer 1: Async Binary Magic Bytes, JPEG EOI/APP11, PNG zTXt/caBX/eXIf, WebP chunks, & SynthID/C2PA scan
    const binaryReport = await scanBinaryAndProvenanceAsync(bytes, safeFileName);
    const { magicByteInfo } = binaryReport;
    const intake = inspectFileIntakeGuard(bytes, file, magicByteInfo.detectedFormat);

    const lowerName = safeFileName.toLowerCase();
    const isPdf =
      magicByteInfo.detectedFormat === 'PDF' ||
      file.type === 'application/pdf' ||
      lowerName.endsWith('.pdf');
    const isApk =
      intake.camouflagedApk.isCamouflagedApk ||
      magicByteInfo.detectedFormat === 'APK' ||
      file.type === 'application/vnd.android.package-archive' ||
      lowerName.endsWith('.apk');
    const isDocx =
      !isApk &&
      (magicByteInfo.detectedFormat === 'DOCX' || lowerName.endsWith('.docx'));
    const isImage = !isPdf && !isDocx && !isApk;

    // Layer 2 & 7: EXIF/XMP/IPTC/ICC/Timeline + PDF/DOCX/APK deep inspection
    const [exifReport, pdfInspection, docxInspection, apkInspection] = await Promise.all([
      isImage
        ? analyzeExifAndTimeline(bytes, binaryReport, safeFileName)
        : Promise.resolve<ExtendedMetadataReport>({
            detectedEditor: binaryReport.detectedEditor,
            detectedAiTrace: binaryReport.detectedAiTrace,
            cameraSignals: [],
            hasOpticalCameraTags: false,
            opticalTags: [],
            timelineDivergenceMinutes: null,
            hasTimelineAnomaly: false,
            hasIccProfile: false,
            aiDetails: binaryReport.aiDetails,
          }),
      isPdf ? parsePdfDocument(bytes) : Promise.resolve(undefined),
      isDocx ? parseDocxDocument(bytes) : Promise.resolve(undefined),
      isApk ? parseApkDocument(bytes) : Promise.resolve(undefined),
    ]);

    // Explicitly wipe raw uploaded binary buffer from RAM once structural parsers finish
    zeroizeBuffer(bytes);

  const ramPreview = isImage ? await fileToRamImageDataUrl(file) : null;
  const imageUrl = ramPreview?.dataUrl ?? '';

  onProgress?.(2);
  // Layer 3, 5, 6 in parallel for images
  const emptyOcr: ExtendedOcrReport = {
    status: 'unavailable',
    words: [],
    rgbPatch: { hasPatchAnomaly: false, maxDeltaRgb: 0 },
    baselineAlignment: { isAligned: true, maxDeltaYPx: 0, maxHeightDiffPx: 0 },
  };

  const [qrisReport, ocrReport, fftReport] =
    isImage && imageUrl
      ? await Promise.all([
          analyzeQrFromImageUrl(imageUrl),
          runOcrVerifier(imageUrl, safeFileName),
          run2dFftRecaptureAnalysis(imageUrl),
        ])
      : [null, emptyOcr, null];

  onProgress?.(3);
  // Layer 4: Dual-quality statistical Z-Score JPEG ELA
  const ela = isImage && imageUrl ? await runZScoreElaAnalysis(imageUrl) : null;

  const docEditor =
    pdfInspection?.creator && /canva|wps|photoshop|figma|ilovepdf/i.test(pdfInspection.creator)
      ? pdfInspection.creator
      : docxInspection?.application && /wps|canva/i.test(docxInspection.application)
        ? docxInspection.application
        : null;

  const effectiveEditor = exifReport.detectedEditor ?? docEditor;
  const isRecapture =
    isImage &&
    (exifReport.hasOpticalCameraTags ||
      exifReport.cameraSignals.length >= 2 ||
      Boolean(exifReport.make && exifReport.model) ||
      exifReport.cameraSignals.includes('Nama file kamera') ||
      Boolean(fftReport?.isMoireDetected));

  const cameraLabel =
    [exifReport.make, exifReport.model].filter(Boolean).join(' ') ||
    exifReport.cameraSignals[0] ||
    null;

  const inferredBank =
    ocrReport.extractedBank ??
    detectInstitutionFromText(
      `${safeFileName} ${pdfInspection?.textPreview ?? ''} ${docxInspection?.textPreview ?? ''}`,
    ) ??
    (qrisReport?.kind === 'qris'
      ? 'QRIS'
      : isApk
        ? 'Paket Aplikasi Android (.apk)'
        : isPdf
          ? 'Dokumen Mutasi / PDF'
          : isDocx
            ? 'Dokumen DOCX'
            : 'QRIS');

  const nominalAmount =
    ocrReport.total ?? ocrReport.nominal ?? qrisReport?.amount ?? 0;

  const fraudAlerts = evaluateScamRadar({
    hasEditorTrace: Boolean(effectiveEditor),
    editorName: effectiveEditor,
    hasAiTrace: Boolean(exifReport.detectedAiTrace),
    aiName: exifReport.detectedAiTrace,
    isRecapture,
    cameraLabel,
    elaHotspotRatio: ela?.hotspotRatio,
    qrisReport: qrisReport ?? undefined,
    claimedBank: inferredBank,
    pdfInspection,
    docxInspection,
    apkInspection,
    magicByteInfo,
    isPdf,
    isDocx,
    isApk,
    fileName: safeFileName,
    fileLastModifiedMs: file.lastModified,
    imageDimensions: ela ? { width: ela.width, height: ela.height } : undefined,
    arithmeticMismatch: ocrReport.status === 'mismatch',
    nominalAmount,
    ocrSnippet: ocrReport.snippet,
    hasTimelineAnomaly: exifReport.hasTimelineAnomaly,
    hasRgbPatchAnomaly: ocrReport.rgbPatch.hasPatchAnomaly,
    hasBaselineAnomaly: !ocrReport.baselineAlignment.isAligned,
    hasFftMoire: Boolean(fftReport?.isMoireDetected),
    hasTrailingEoiAnomaly: binaryReport.hasTrailingAnomaly,
  });

  const staleOrCropped = fraudAlerts.some((a) => a.id === 'stale_or_cropped' && a.triggered);

  const chatCompression = detectChatRecompression(
    safeFileName,
    ela ? { width: ela.width, height: ela.height } : ramPreview ? { width: ramPreview.width, height: ramPreview.height } : undefined,
    exifReport,
    isImage,
  );

  const hasTrailingOrPolyglot =
    binaryReport.hasTrailingAnomaly || intake.polyglotInfo.hasPolyglotSmuggling;

  const evaluated = computeWeightedForensicVerdict({
    magicByteInfo,
    trailingBytesAfterEoi: binaryReport.trailingBytesAfterEoi,
    hasTrailingAnomaly: hasTrailingOrPolyglot,
    detectedAiTrace: exifReport.detectedAiTrace,
    detectedEditor: effectiveEditor,
    hasOpticalCameraTags: exifReport.hasOpticalCameraTags,
    opticalCameraTags: exifReport.opticalTags,
    cameraLabel,
    hasTimelineAnomaly: exifReport.hasTimelineAnomaly,
    timelineDivergenceMinutes: exifReport.timelineDivergenceMinutes,
    timelineWarning: exifReport.timelineWarning,
    fftReport,
    elaReport: ela
      ? {
          maxZScore: ela.maxZScore,
          anomalousBlockCount: ela.anomalousBlockCount,
          hotspotRatio: ela.hotspotRatio,
        }
      : null,
    ocrReport,
    qrisReport,
    pdfInspection,
    docxInspection,
    apkInspection,
    isDocx,
    isApk,
    isCamouflagedApk: intake.camouflagedApk.isCamouflagedApk,
    isRecaptureHint: isRecapture && !exifReport.hasOpticalCameraTags,
    staleOrCropped,
  });

  const signals = buildThreeSignals({
    magicByteInfo,
    isRecapture,
    cameraLabel,
    fftReport,
    detectedAiTrace: exifReport.detectedAiTrace,
    effectiveEditor,
    pdfInspection,
    docxInspection,
    apkInspection,
    isApk,
    qrisReport,
    ocrReport,
  });

  const roiRegions: AnomalyRegion[] = [];
  if (ocrReport.rgbPatch.hasPatchAnomaly && ocrReport.rgbPatch.flaggedBox && ela) {
    const b = ocrReport.rgbPatch.flaggedBox;
    roiRegions.push({
      x: Math.max(0.02, b.x0 / ela.width - 0.03),
      y: Math.max(0.02, b.y0 / ela.height - 0.02),
      width: Math.min(0.85, (b.x1 - b.x0) / ela.width + 0.06),
      height: Math.min(0.35, (b.y1 - b.y0) / ela.height + 0.04),
      label: 'Tambalan Warna di Sekitar Angka',
      severity: 'danger',
    });
  }
  if (ela?.hotspotRegions.length) {
    roiRegions.push(...ela.hotspotRegions);
  } else if (isImage && roiRegions.length === 0) {
    roiRegions.push({
      x: 0.18,
      y: 0.24,
      width: 0.64,
      height: 0.16,
      label:
        evaluated.verdict === 'TERDETEKSI_EDITAN'
          ? 'Fokus Cek Nominal'
          : 'Area Nominal Fokus Cek',
      severity: evaluated.verdict === 'TERDETEKSI_EDITAN' ? 'danger' : 'warning',
    });
  }

    const finalResult: VerificationResult = {
      id: `local-${Date.now()}`,
      mode: 'local',
      engineBadge: '100% Lokal Browser',
      verdict: evaluated.verdict,
      verdictBadge: evaluated.verdictBadge,
      headline: evaluated.headline,
      summary: evaluated.summary,
      checkedAtWib: formatWibTimestamp(),
      fileName: safeFileName,
      fileSizeLabel: formatFileSize(file.size),
      sha256Short,
      imageUrl,
      elaImageUrl: ela?.elaDataUrl,
      elaHotspotRatio: ela?.hotspotRatio,
      isPdf,
      isDocx,
      isApk,
      magicByteInfo,
      exifReport,
      aiProvenance: exifReport.aiDetails,
      chatCompression: chatCompression.isChatCompressed
        ? {
            isChatCompressed: true,
            chatApp: chatCompression.chatApp,
            notice: chatCompression.notice,
            actionAdvice: chatCompression.actionAdvice,
          }
        : undefined,
      intakeWarnings:
        intake.fileNameInfo.hasRtloSpoofing ||
        intake.polyglotInfo.hasPolyglotSmuggling ||
        intake.camouflagedApk.isCamouflagedApk
          ? {
              hasRtloSpoofing: intake.fileNameInfo.hasRtloSpoofing,
              rtloWarning: intake.fileNameInfo.warning,
              hasPolyglotSmuggling: intake.polyglotInfo.hasPolyglotSmuggling,
              polyglotWarning: intake.polyglotInfo.warning,
              isCamouflagedApk: intake.camouflagedApk.isCamouflagedApk,
            }
          : undefined,
      qrisReport: qrisReport ?? undefined,
      ocrReport,
      pdfInspection,
      docxInspection,
      apkInspection,
      imageDimensions: ela ? { width: ela.width, height: ela.height } : undefined,
      signals,
      fraudAlerts,
      receipt: {
        bank: inferredBank,
        nominal: ocrReport.nominal ?? qrisReport?.amount ?? 0,
        adminFee: ocrReport.adminFee ?? 0,
        total: ocrReport.total ?? qrisReport?.amount ?? 0,
        declaredTotal: ocrReport.status === 'mismatch' ? ocrReport.nominal : undefined,
        timestampWib:
          ocrReport.timestampText ??
          formatWibTimestamp(new Date(file.lastModified || Date.now())),
        referenceId: ocrReport.referenceId ?? `LCL-${sha256Short}`,
        maskedAccount: ocrReport.maskedAccount ?? 'Tersensor Otomatis',
        recipientName: qrisReport?.merchantName,
      },
      roiRegions,
      technicalEvidence: evaluated.technicalEvidence,
    };

    rateLimiter.setCachedResult(sha256Full, finalResult);
    return finalResult;
  } finally {
    rateLimiter.releaseMutex();
  }
}
