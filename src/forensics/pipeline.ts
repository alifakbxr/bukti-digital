import { detectInstitutionFromText } from '../constants/banks';
import { rateLimiter } from '../security/rateLimiter';
import { sanitizeUntrustedString } from '../security/sanitizer';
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
import { scanBinaryAndProvenance } from './binaryScanner';
import { parseApkDocument, parseDocxDocument, parsePdfDocument } from './docInspector';
import { runZScoreElaAnalysis } from './elaAnalyzer';
import { type FftMoireReport, run2dFftRecaptureAnalysis } from './fftRecapture';
import { analyzeExifAndTimeline, type ExtendedMetadataReport } from './metadataAnalyzer';
import { type ExtendedOcrReport, runOcrVerifier } from './ocrVerifier';
import { analyzeQrFromImageUrl } from './qrisAnalyzer';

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
  let verdictBadge = 'AMAN';
  let headline = 'Pemeriksaan lokal bersih dari jejak edit & AI';
  let summary =
    'Ketujuh lapis pemeriksaan di perangkatmu tidak menemukan jejak editor, tambalan piksel RGB, maupun tautan berbahaya.';

  if (hardOverrides.length > 0) {
    verdict = 'TERDETEKSI_EDITAN';
    if (!input.magicByteInfo.extensionMatch) {
      verdictBadge = 'BERKAS MENCURIGAKAN';
      headline = 'Ekstensi berkas tidak sesuai isi aslinya';
      summary =
        input.magicByteInfo.spoofWarning ??
        'Berkas ini kemungkinan diubah ekstensinya untuk mengelabui penerima.';
    } else if (input.isApk || input.apkInspection?.hasSuspiciousSignals) {
      verdictBadge = 'WASPADA FILE APK';
      headline = 'Berkas APK berisiko tinggi (potensi pencurian OTP / malware)';
      summary =
        input.apkInspection?.dangerousPermissions.length
          ? `Paket Android ini meminta izin sensitif (${input.apkInspection.dangerousPermissions.slice(0, 3).join(', ')}). Jangan pernah pasang file APK dari chat tidak dikenal.`
          : 'File instalasi aplikasi Android (.apk) sering disamarkan sebagai undangan, resi kurir, atau surat tilang. Jangan pasang di ponsel.';
    } else if (input.qrisReport?.kind === 'qris' && input.qrisReport.crcValid === false) {
      verdictBadge = 'QRIS TERDETEKSI UBAHAN';
      headline = 'Checksum CRC-16 QRIS gagal — payload telah diubah';
      summary =
        input.qrisReport.warning ??
        'Validasi ISO/IEC 13239 CRC-16 mendeteksi perubahan pada kode QRIS. Jangan transfer sebelum verifikasi ulang.';
    } else if (input.qrisReport?.isSuspiciousUrl) {
      verdictBadge = 'WASPADA QUISHING QR';
      headline = 'QR Code mengarah ke tautan eksternal mencurigakan';
      summary =
        input.qrisReport.warning ??
        'Kode QR bukan standar pembayaran QRIS EMVCo yang sah.';
    } else if (input.pdfInspection?.hasSuspiciousUri || input.docxInspection?.hasSuspiciousSignals) {
      verdictBadge = `WASPADA ${input.isDocx ? 'DOCX' : 'PDF'} / PHISHING`;
      headline = `Dokumen ${input.isDocx ? 'DOCX' : 'PDF'} memuat tautan eksternal atau sinyal tidak resmi`;
      summary =
        'Ditemukan URL tersemat atau metadata pembuat non-institusi. Waspadai modus surat palsu WA.';
    } else if (input.detectedAiTrace) {
      verdictBadge = 'TERDETEKSI EDITAN / AI';
      headline = `Terdeteksi provenance AI (${input.detectedAiTrace})`;
      summary =
        'Metadata berkas memuat tanda gambar hasil olahan/generasi AI. Jangan terima sebagai bukti transfer sah sebelum cek mutasi.';
    } else if (input.ocrReport.status === 'mismatch' || input.ocrReport.rgbPatch?.hasPatchAnomaly) {
      verdictBadge = 'TERDETEKSI EDITAN / AI';
      headline = 'Waspada: Nominal atau piksel area angka diduga diubah';
      summary =
        'Ditemukan ketidaksesuaian hitungan nominal atau tambalan warna piksel di sekitar angka transfer. Wajib cek mutasi bank.';
    } else if (input.detectedEditor) {
      verdictBadge = 'TERDETEKSI EDITAN / AI';
      headline = `Terdeteksi jejak aplikasi edit (${input.detectedEditor})`;
      summary =
        'Metadata berkas menunjukkan file pernah diproses dengan pengolah grafis. Periksa area nominal di Sorotan ELA dan cek mutasi masuk.';
    } else {
      verdictBadge = 'TERDETEKSI EDITAN / AI';
      headline = 'Terdeteksi anomali manipulasi piksel / struktur berkas';
      summary = `Pemeriksaan berlapis memicu peringatan: ${hardOverrides[0]}.`;
    }
  } else if (recaptureSignals.length > 0) {
    verdict = 'PERLU_CEK_MUTASI';
    verdictBadge = 'PERLU CEK MUTASI';
    if (input.hasOpticalCameraTags || input.fftReport?.isMoireDetected || input.isRecaptureHint) {
      headline = 'Foto dari layar HP lain — cek mutasi bank Anda';
      summary =
        'Bukti ini terdeteksi sebagai foto ulang layar perangkat lain (EXIF kamera / kisi moiré FFT). Pastikan dana benar-benar masuk di mutasi rekening.';
    } else {
      headline = 'Terdapat anomali kronologi / potongan — cek mutasi';
      summary =
        'Metadata tidak memuat jejak editor, namun waktu file atau proporsi gambar mengindikasikan bukti lama/terpotong.';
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
        label: 'Sumber Tangkapan',
        status: 'danger',
        valueLabel: 'Ekstensi Berkas Tidak Cocok',
        explanation:
          magicByteInfo.spoofWarning ??
          'Format biner tidak sesuai dengan nama ekstensi file.',
      }
    : isApk
      ? {
          id: 'capture_source',
          label: 'Jenis Berkas',
          status: 'danger',
          valueLabel: 'Paket Aplikasi Android (APK)',
          explanation:
            'Berkas ini adalah aplikasi yang dapat dipasang di Android, bukan gambar atau bukti transfer bank.',
        }
      : isRecapture || fftReport?.isMoireDetected
        ? {
            id: 'capture_source',
            label: 'Sumber Tangkapan',
            status: 'warning',
            valueLabel: 'Foto dari Layar HP Lain',
            explanation: `Terdeteksi ${cameraLabel ? `EXIF kamera (${cameraLabel})` : 'pola kisi layar'} ${fftReport?.isMoireDetected ? `& skor moiré FFT ${Math.round(fftReport.moireScore * 100)}%` : ''}. Wajib cek mutasi bank.`,
          }
        : {
            id: 'capture_source',
            label: 'Sumber Tangkapan',
            status: 'clean',
            valueLabel: `Screenshot Asli Digital (${magicByteInfo.detectedFormat})`,
            explanation:
              'Header biner valid, tanpa tag optik lensa kamera fisik maupun pola moiré layar FFT 2D.',
          };

  const editorSignal: CheckSignal = detectedAiTrace
    ? {
        id: 'editor_trace',
        label: 'Jejak Aplikasi Edit / AI',
        status: 'danger',
        valueLabel: `Terdeteksi ${detectedAiTrace}`,
        explanation:
          'Metadata berkas memuat tanda gambar buatan AI atau provenance C2PA/SynthID.',
      }
    : effectiveEditor
      ? {
          id: 'editor_trace',
          label: 'Jejak Aplikasi Edit / AI',
          status: 'danger',
          valueLabel: `Terdeteksi ${effectiveEditor}`,
          explanation: `Metadata dan jejak piksel memuat tanda pengolah grafis (${effectiveEditor}). Waspadai perubahan nominal.`,
        }
      : ocrReport.rgbPatch?.hasPatchAnomaly
        ? {
            id: 'editor_trace',
            label: 'Jejak Aplikasi Edit / AI',
            status: 'danger',
            valueLabel: `Anomali Tambalan RGB (Δ ${ocrReport.rgbPatch.maxDeltaRgb.toFixed(1)})`,
            explanation:
              'Warna latar di sekitar angka nominal berbeda tajam dari latar struk sekitarnya.',
          }
        : {
            id: 'editor_trace',
            label: 'Jejak Aplikasi Edit / AI',
            status: 'clean',
            valueLabel: 'Bersih dari Jejak Editor / AI',
            explanation:
              'Pemindaian EXIF/XMP/chunk biner lokal bersih dari Canva, Photoshop, maupun generator AI.',
          };

  const arithmeticSignal: CheckSignal =
    isApk || apkInspection?.hasSuspiciousSignals
      ? {
          id: 'arithmetic',
          label: 'Izin & Tautan APK',
          status: 'danger',
          valueLabel: apkInspection?.dangerousPermissions.length
            ? `${apkInspection.dangerousPermissions.length} Izin Sensitif Terdeteksi`
            : 'Waspada Malware / Pencuri OTP',
          explanation:
            apkInspection?.guardWarning ??
            'Paket APK meminta akses SMS/Aksesibilitas atau memuat kode eksekusi DEX. Jangan dipasang.',
        }
      : pdfInspection?.hasSuspiciousUri || docxInspection?.hasSuspiciousSignals
        ? {
            id: 'arithmetic',
            label: 'Konsistensi & Tautan Dokumen',
            status: 'danger',
            valueLabel: `Ditemukan ${(pdfInspection?.uris.length ?? 0) + (docxInspection?.uris.length ?? 0)} Tautan / Anomali`,
            explanation:
              pdfInspection?.guardWarning ??
              docxInspection?.guardWarning ??
              'Dokumen memuat tautan URL atau metadata tidak resmi. Jangan klik tautan di dalam dokumen.',
          }
        : qrisReport?.kind === 'qris' && qrisReport.crcValid === false
          ? {
              id: 'arithmetic',
              label: 'Dekode QRIS & CRC-16',
              status: 'danger',
              valueLabel: 'Checksum CRC-16 QRIS Gagal',
              explanation:
                qrisReport.warning ??
                'Payload QRIS tidak lolos validasi ISO/IEC 13239 CRC-16 CCITT.',
            }
          : qrisReport?.isSuspiciousUrl
            ? {
                id: 'arithmetic',
                label: 'Dekode QRIS & Nominal',
                status: 'danger',
                valueLabel: 'QR Mengarah ke URL Mencurigakan',
                explanation: qrisReport.warning ?? 'Waspadai modus quishing (QR phishing).',
              }
            : ocrReport.status === 'mismatch'
              ? {
                  id: 'arithmetic',
                  label: 'Konsistensi Hitungan (OCR)',
                  status: 'danger',
                  valueLabel: `Angka Tidak Sinkron (${formatRupiah(ocrReport.nominal ?? 0)} vs ${formatRupiah(ocrReport.total ?? 0)})`,
                  explanation:
                    'Nominal yang terbaca pada header berbeda dengan rincian transfer di bawahnya.',
                }
              : ocrReport.status === 'matched'
                ? {
                    id: 'arithmetic',
                    label: qrisReport?.kind === 'qris' ? 'Konsistensi Hitungan & QRIS' : 'Konsistensi Hitungan (OCR)',
                    status: 'clean',
                    valueLabel:
                      qrisReport?.kind === 'qris'
                        ? `Cocok (${formatRupiah(ocrReport.total ?? 0)} · QRIS CRC-16 Valid)`
                        : `Cocok (${formatRupiah(ocrReport.total ?? 0)})`,
                    explanation: qrisReport?.merchantName
                      ? `QRIS terdekode valid untuk merchant ${qrisReport.merchantName} (${qrisReport.merchantCity ?? 'ID'}).`
                      : 'Nominal transfer, biaya admin, dan total akhir pada struk sinkron 100%.',
                  }
                : {
                    id: 'arithmetic',
                    label: 'Konsistensi Hitungan',
                    status: effectiveEditor ? 'warning' : 'clean',
                    valueLabel: effectiveEditor
                      ? 'Wajib Cocokkan Mutasi'
                      : 'Cocokkan Nominal di Struk',
                    explanation: qrisReport?.merchantName
                      ? `QRIS terdekode (CRC-16 ${qrisReport.crcValid ? 'Valid' : 'Perlu Cek'}): ${qrisReport.merchantName}.`
                      : 'Pemeriksaan biner, FFT 2D, dan piksel ELA selesai. Pastikan nominal sesuai mutasi Anda.',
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
    const safeFileName = sanitizeUntrustedString(file.name, 160) || 'berkas_bukti';
    const buffer = await file.arrayBuffer();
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

    const bytes = new Uint8Array(buffer);

    // Layer 1: Binary Magic Bytes, JPEG EOI Trailing, PNG/JPEG chunk provenance
    const binaryReport = scanBinaryAndProvenance(bytes, safeFileName);
    const { magicByteInfo } = binaryReport;

  const lowerName = safeFileName.toLowerCase();
  const isPdf =
    magicByteInfo.detectedFormat === 'PDF' ||
    file.type === 'application/pdf' ||
    lowerName.endsWith('.pdf');
  const isApk =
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

  const evaluated = computeWeightedForensicVerdict({
    magicByteInfo,
    trailingBytesAfterEoi: binaryReport.trailingBytesAfterEoi,
    hasTrailingAnomaly: binaryReport.hasTrailingAnomaly,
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
      label: `Tambalan RGB Δ${ocrReport.rgbPatch.maxDeltaRgb.toFixed(0)}`,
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
          ? 'Fokus Cek Nominal (ELA)'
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
