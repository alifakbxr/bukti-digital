import React, { useState } from 'react';
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  MessageCircleWarning,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { defangUrl } from '../security/sanitizer';
import type { SignalStatus, VerificationResult } from '../types/verification';
import { formatRupiah } from '../utils/forensicHelpers';

interface VerdictCardProps {
  result: VerificationResult;
}

function getSignalIcon(status: SignalStatus) {
  if (status === 'clean') {
    return <CheckCircle2 className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />;
  }
  if (status === 'warning') {
    return <AlertTriangle className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" aria-hidden="true" />;
  }
  return <XCircle className="w-4 h-4 text-[#DC2626] shrink-0 mt-0.5" aria-hidden="true" />;
}

export const VerdictCard: React.FC<VerdictCardProps> = ({ result }) => {
  const [showTechnical, setShowTechnical] = useState(false);

  const theme =
    result.verdict === 'AMAN'
      ? {
          surface: 'bg-[#ECFDF5] border-[#A7F3D0]',
          text: 'text-[#059669]',
          badgeBg: 'bg-[#059669] text-white',
          icon: <ShieldCheck className="w-5 h-5 text-[#059669] shrink-0" aria-hidden="true" />,
        }
      : result.verdict === 'PERLU_CEK_MUTASI'
        ? {
            surface: 'bg-[#FFFBEB] border-[#FDE68A]',
            text: 'text-[#D97706]',
            badgeBg: 'bg-[#D97706] text-white',
            icon: <AlertTriangle className="w-5 h-5 text-[#D97706] shrink-0" aria-hidden="true" />,
          }
        : {
            surface: 'bg-[#FEF2F2] border-[#FECACA]',
            text: 'text-[#DC2626]',
            badgeBg: 'bg-[#DC2626] text-white',
            icon: <ShieldAlert className="w-5 h-5 text-[#DC2626] shrink-0" aria-hidden="true" />,
          };

  const hasCameraMeta = Boolean(
    result.exifReport?.make ||
      result.exifReport?.model ||
      result.exifReport?.lensModel ||
      result.exifReport?.exposureTime,
  );

  const aiProv = result.aiProvenance;

  return (
    <div className="space-y-3.5" data-testid="verdict-card" data-verdict={result.verdict}>
      {/* Status Banner Card */}
      <section
        aria-label="Hasil ringkas verifikasi"
        className={`rounded-2xl border p-4 ${theme.surface}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2">
            {theme.icon}
            <span
              className={`px-2.5 py-0.5 rounded-md text-[11px] font-bold tracking-wide whitespace-nowrap ${theme.badgeBg}`}
            >
              {result.verdictBadge}
            </span>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-[#6B7280] font-mono-tabular whitespace-nowrap">
            <span className="font-sans font-semibold text-[#111827]">Dicek di Perangkat Kamu</span>
            <span aria-hidden="true">·</span>
            <span>Kode:{result.sha256Short}</span>
          </div>
        </div>

        <h2 className={`mt-3 text-[16px] font-bold leading-snug ${theme.text}`}>
          {result.headline}
        </h2>
        <p className="mt-1 text-[13px] leading-relaxed text-[#111827]">{result.summary}</p>

        <div className="mt-3 pt-2.5 border-t border-black/10 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-[#6B7280] font-mono-tabular">
          <span>Dicek: {result.checkedAtWib}</span>
          <span aria-hidden="true">·</span>
          <span className="truncate max-w-[180px]">{result.fileName}</span>
          <span aria-hidden="true">·</span>
          <span>{result.fileSizeLabel}</span>
          {result.magicByteInfo && (
            <>
              <span aria-hidden="true">·</span>
              <span
                className={
                  result.magicByteInfo.extensionMatch
                    ? 'text-[#059669]'
                    : 'text-[#DC2626] font-semibold'
                }
              >
                Format Asli: {result.magicByteInfo.detectedFormat}
              </span>
            </>
          )}
        </div>

        {/* File-Intake Spoofing / Hidden Payload Warnings */}
        {result.intakeWarnings &&
          (result.intakeWarnings.hasRtloSpoofing ||
            result.intakeWarnings.hasPolyglotSmuggling) && (
            <div
              data-testid="intake-warning-panel"
              className="mt-2.5 rounded-xl border border-[#FECACA] bg-white/90 p-2.5 text-[12px] text-[#DC2626] space-y-1"
            >
              <div className="font-bold flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Peringatan Keamanan File</span>
              </div>
              {result.intakeWarnings.hasRtloSpoofing && (
                <p className="text-[#111827] leading-snug">
                  Nama file ini memakai karakter khusus tersembunyi untuk membalik teks agar
                  terlihat seperti foto atau dokumen biasa.
                </p>
              )}
              {result.intakeWarnings.hasPolyglotSmuggling && (
                <p className="text-[#111827] leading-snug">
                  Ada data tambahan tersembunyi berukuran besar di bagian akhir file gambar ini.
                  Jangan lanjutkan sebelum dana masuk mutasi rekening kamu.
                </p>
              )}
            </div>
          )}

        {/* WhatsApp / Chat Compression Context Banner */}
        {result.chatCompression?.isChatCompressed && (
          <div
            data-testid="chat-compression-notice"
            className="mt-2.5 rounded-xl border border-[#FDE68A] bg-white/90 p-2.5 text-[12px] text-[#111827] space-y-1"
          >
            <div className="font-semibold flex items-center gap-1.5 text-[#D97706]">
              <MessageCircleWarning className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Dikirim Lewat {result.chatCompression.chatApp ?? 'Aplikasi Chat'}</span>
            </div>
            <p className="leading-snug text-[#4B5563]">
              Gambar ini tampak sudah dikecilkan otomatis oleh aplikasi chat (seperti WhatsApp),
              sehingga jejak edit lama atau label AI bisa tertutup. Minta pengirim kirim ulang lewat
              menu <strong>Dokumen / HD</strong> supaya lebih jelas dicek.
            </p>
          </div>
        )}

        {/* SynthID & AI Provenance Inspection Panel */}
        {aiProv && (
          <div
            data-testid="ai-provenance-panel"
            className={`mt-2.5 rounded-xl border p-2.5 text-[12px] space-y-1 ${
              aiProv.detected
                ? 'border-[#FECACA] bg-white/95 text-[#111827]'
                : 'border-black/10 bg-white/85 text-[#111827]'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold flex items-center gap-1.5">
                <Sparkles
                  className={`w-3.5 h-3.5 shrink-0 ${
                    aiProv.detected ? 'text-[#DC2626]' : 'text-[#059669]'
                  }`}
                  aria-hidden="true"
                />
                <span>Cek Gambar AI &amp; Google SynthID</span>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-bold whitespace-nowrap ${
                  aiProv.detected
                    ? 'bg-[#DC2626] text-white'
                    : 'bg-[#ECFDF5] text-[#059669] border border-[#A7F3D0]'
                }`}
              >
                {aiProv.detected
                  ? aiProv.synthIdDetected
                    ? 'TERDETEKSI SYNTHID / AI'
                    : 'TERDETEKSI TANDA AI'
                  : 'TIDAK ADA TANDA AI DI FILE'}
              </span>
            </div>

            {aiProv.detected ? (
              <div className="space-y-1">
                <p className="text-[#DC2626] font-medium leading-snug">
                  Ditemukan label resmi pembuat gambar AI: <strong>{aiProv.label}</strong>.
                </p>
                {aiProv.matchedSignals.length > 0 && (
                  <p className="text-[11px] text-[#4B5563]">
                    Tanda yang cocok: {aiProv.matchedSignals.join(' · ')}
                  </p>
                )}
              </div>
            ) : (
              <p className="text-[11px] text-[#6B7280] leading-snug">
                Tidak ditemukan label Google SynthID, Content Credentials (C2PA), ChatGPT, Firefly,
                Midjourney, maupun pembuat gambar AI lain di file ini.{' '}
                {!result.isPdf &&
                  !result.isDocx &&
                  !result.isApk &&
                  'Catatan: kalau gambar pernah dikirim lewat chat biasa atau di-screenshot ulang, label AI asli bisa ikut terhapus.'}
              </p>
            )}
          </div>
        )}

        {/* Camera Details (if captured from physical lens) */}
        {hasCameraMeta && result.exifReport && (
          <div className="mt-2.5 rounded-xl border border-black/10 bg-white/80 p-2.5 text-[11px] text-[#111827] space-y-1">
            <div className="font-semibold flex items-center gap-1.5">
              <Camera className="w-3.5 h-3.5 text-[#D97706]" aria-hidden="true" />
              <span>Info Kamera Pemotret</span>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[#6B7280] font-mono-tabular">
              {result.exifReport.make && <span>Merek: {result.exifReport.make}</span>}
              {result.exifReport.model && <span>Tipe HP: {result.exifReport.model}</span>}
              {result.exifReport.lensModel && <span>Lensa: {result.exifReport.lensModel}</span>}
              {result.exifReport.dateTimeOriginal && (
                <span>Waktu Foto: {result.exifReport.dateTimeOriginal}</span>
              )}
            </div>
          </div>
        )}

        {/* QR / QRIS Decoded Panel */}
        {result.qrisReport && (
          <div
            data-testid="qris-inspector-panel"
            className="mt-2.5 rounded-xl border border-black/10 bg-white/85 p-2.5 text-[11px] text-[#111827] space-y-1"
          >
            <div className="font-semibold flex items-center gap-1.5">
              <QrCode className="w-3.5 h-3.5 text-[#111827]" aria-hidden="true" />
              <span>
                {result.qrisReport.kind === 'qris'
                  ? 'Info Kode QRIS Terbaca'
                  : result.qrisReport.kind === 'url'
                    ? 'Kode QR Berisi Link Website'
                    : 'Info Kode QR Terbaca'}
              </span>
            </div>
            {result.qrisReport.kind === 'qris' ? (
              <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[#6B7280] font-mono-tabular">
                {result.qrisReport.merchantName && (
                  <span>
                    Nama Penerima:{' '}
                    <strong className="text-[#111827]">{result.qrisReport.merchantName}</strong>
                  </span>
                )}
                {result.qrisReport.merchantCity && (
                  <span>Kota: {result.qrisReport.merchantCity}</span>
                )}
                {typeof result.qrisReport.amount === 'number' && (
                  <span>Nominal QRIS: {formatRupiah(result.qrisReport.amount)}</span>
                )}
                {result.qrisReport.acquirerDomain && (
                  <span>Penyelenggara: {result.qrisReport.acquirerDomain}</span>
                )}
                {typeof result.qrisReport.crcValid === 'boolean' && (
                  <span
                    className={`font-semibold ${
                      result.qrisReport.crcValid ? 'text-[#059669]' : 'text-[#DC2626]'
                    }`}
                  >
                    {result.qrisReport.crcValid ? 'Kode QRIS Valid' : 'Kode QRIS Tidak Valid'}
                  </span>
                )}
              </div>
            ) : (
              <div
                className={`font-mono-tabular break-all select-all ${
                  result.qrisReport.isSuspiciousUrl ? 'text-[#DC2626] font-semibold' : 'text-[#6B7280]'
                }`}
              >
                {result.qrisReport.kind === 'url' || result.qrisReport.isSuspiciousUrl
                  ? defangUrl(result.qrisReport.rawPayload)
                  : result.qrisReport.rawPayload}
              </div>
            )}
          </div>
        )}

        {/* PDF Inspection Details */}
        {result.pdfInspection && (
          <div
            data-testid="pdf-inspector-panel"
            className="mt-2.5 rounded-xl border border-black/10 bg-white/85 p-2.5 text-[11px] text-[#111827] space-y-1"
          >
            <div className="font-semibold">Info Dokumen PDF</div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[#6B7280] font-mono-tabular">
              {typeof result.pdfInspection.pageCount === 'number' && (
                <span>Halaman: {result.pdfInspection.pageCount}</span>
              )}
              {result.pdfInspection.creator && (
                <span>Dibuat pakai: {result.pdfInspection.creator}</span>
              )}
              {result.pdfInspection.producer && (
                <span>Aplikasi: {result.pdfInspection.producer}</span>
              )}
              {result.pdfInspection.creationDate && (
                <span>Tanggal Buat: {result.pdfInspection.creationDate}</span>
              )}
              {result.pdfInspection.modDate && (
                <span>Tanggal Ubah: {result.pdfInspection.modDate}</span>
              )}
            </div>
            {result.pdfInspection.uris.length > 0 && (
              <div className="text-[#DC2626] font-medium font-mono-tabular break-all">
                Link di dalam file (dinonaktifkan):{' '}
                {result.pdfInspection.uris.map((u) => defangUrl(u)).join(', ')}
              </div>
            )}
            {result.pdfInspection.guardWarning && (
              <div className="text-[#D97706] font-medium">{result.pdfInspection.guardWarning}</div>
            )}
            {result.pdfInspection.textPreview && (
              <p className="text-[#6B7280] line-clamp-2">
                Cuplikan isi: {result.pdfInspection.textPreview}
              </p>
            )}
          </div>
        )}

        {/* DOCX Inspection Details */}
        {result.docxInspection && (
          <div
            data-testid="docx-inspector-panel"
            className="mt-2.5 rounded-xl border border-black/10 bg-white/85 p-2.5 text-[11px] text-[#111827] space-y-1"
          >
            <div className="font-semibold">Info Dokumen DOCX</div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[#6B7280] font-mono-tabular">
              {result.docxInspection.creator && <span>Pembuat: {result.docxInspection.creator}</span>}
              {result.docxInspection.lastModifiedBy && (
                <span>Terakhir diubah: {result.docxInspection.lastModifiedBy}</span>
              )}
              {result.docxInspection.application && (
                <span>Aplikasi: {result.docxInspection.application}</span>
              )}
              {result.docxInspection.revision && <span>Revisi: {result.docxInspection.revision}</span>}
            </div>
            {result.docxInspection.uris.length > 0 && (
              <div className="text-[#DC2626] font-medium font-mono-tabular break-all">
                Link luar di file (dinonaktifkan):{' '}
                {result.docxInspection.uris.map((u) => defangUrl(u)).join(', ')}
              </div>
            )}
            {result.docxInspection.guardWarning && (
              <div className="text-[#D97706] font-medium">{result.docxInspection.guardWarning}</div>
            )}
            {result.docxInspection.textPreview && (
              <p className="text-[#6B7280] line-clamp-2">
                Cuplikan isi: {result.docxInspection.textPreview}
              </p>
            )}
          </div>
        )}

        {/* APK Inspection Details */}
        {result.apkInspection && (
          <div
            data-testid="apk-inspector-panel"
            className="mt-2.5 rounded-xl border border-[#FECACA] bg-white/90 p-2.5 text-[11px] text-[#111827] space-y-1"
          >
            <div className="font-semibold text-[#DC2626]">
              Info File Aplikasi Android (.apk)
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[#6B7280] font-mono-tabular">
              <span>Jumlah File: {result.apkInspection.entryCount}</span>
              <span>
                Manifest Android: {result.apkInspection.hasAndroidManifest ? 'Ada' : 'Tidak ada'}
              </span>
              <span>
                Kode Program: {result.apkInspection.hasClassesDex ? 'Ada' : 'Tidak ada'}
              </span>
            </div>
            {result.apkInspection.dangerousPermissions.length > 0 && (
              <div className="text-[#DC2626] font-semibold font-mono-tabular">
                Izin Sensitif: {result.apkInspection.dangerousPermissions.join(', ')}
              </div>
            )}
            {result.apkInspection.suspiciousKeywords.length > 0 && (
              <div className="text-[#DC2626] font-medium">
                Ciri Modus Penipuan: {result.apkInspection.suspiciousKeywords.join(', ')}
              </div>
            )}
            {result.apkInspection.uris.length > 0 && (
              <div className="text-[#DC2626] font-medium font-mono-tabular break-all">
                Link di dalam APK (dinonaktifkan):{' '}
                {result.apkInspection.uris.map((u) => defangUrl(u)).join(', ')}
              </div>
            )}
            {result.apkInspection.guardWarning && (
              <div className="text-[#D97706] font-medium">{result.apkInspection.guardWarning}</div>
            )}
          </div>
        )}
      </section>

      {/* 3 Pemeriksaan Utama Checklist */}
      <section
        aria-labelledby="three-checks-heading"
        className="rounded-2xl border border-[#E5E7EB] bg-white p-4"
      >
        <h3 id="three-checks-heading" className="text-[13px] font-bold text-[#111827] mb-3">
          3 Hal Utama yang Dicek
        </h3>
        <ul className="divide-y divide-[#E5E7EB]">
          {result.signals.map((signal) => (
            <li key={signal.id} className="py-2.5 first:pt-0 last:pb-0 flex items-start gap-2.5">
              {getSignalIcon(signal.status)}
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-baseline justify-between gap-x-2">
                  <span className="text-[12px] font-medium text-[#6B7280]">{signal.label}</span>
                  <span
                    className={`text-[12px] font-semibold ${
                      signal.status === 'clean'
                        ? 'text-[#059669]'
                        : signal.status === 'warning'
                          ? 'text-[#D97706]'
                          : 'text-[#DC2626]'
                    }`}
                  >
                    {signal.valueLabel}
                  </span>
                </div>
                <p className="mt-0.5 text-[12px] text-[#6B7280] leading-snug">
                  {signal.explanation}
                </p>
              </div>
            </li>
          ))}
        </ul>
      </section>

      {/* Collapsible Detail Teknis (Untuk Ahli) */}
      {result.technicalEvidence && (
        <section
          aria-label="Detail teknis untuk ahli"
          className="rounded-2xl border border-[#E5E7EB] bg-white overflow-hidden"
        >
          <button
            type="button"
            data-testid="technical-evidence-toggle"
            aria-expanded={showTechnical}
            onClick={() => setShowTechnical((open) => !open)}
            className="w-full min-h-[46px] px-4 py-3 flex items-center justify-between gap-3 text-left hover:bg-[#FAFAFA] transition-colors cursor-pointer"
          >
            <span className="inline-flex items-center gap-2 text-[13px] font-bold text-[#111827]">
              <Cpu className="w-4 h-4 text-[#6B7280] shrink-0" aria-hidden="true" />
              <span>Detail Teknis (Untuk Ahli)</span>
            </span>
            <span className="inline-flex items-center gap-2 text-[11px] font-mono-tabular font-semibold text-[#6B7280] shrink-0">
              <span>Skor Risiko {result.technicalEvidence.riskScore}/100</span>
              {showTechnical ? (
                <ChevronUp className="w-4 h-4" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4" aria-hidden="true" />
              )}
            </span>
          </button>

          {showTechnical && (
            <div
              data-testid="technical-evidence-panel"
              className="border-t border-[#E5E7EB] bg-[#FAFAFA] px-4 py-3 space-y-2.5 text-[11px]"
            >
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2">
                  <dt className="text-[#6B7280]">ELA Z-Score Maks (16×16)</dt>
                  <dd className="mt-0.5 font-mono-tabular font-semibold text-[#111827]">
                    {result.technicalEvidence.elaZScoreMax !== null
                      ? `${result.technicalEvidence.elaZScoreMax.toFixed(2)}σ · ${result.technicalEvidence.elaAnomalousBlocks ?? 0} blok anomali`
                      : 'N/A (Non-Gambar)'}
                  </dd>
                </div>

                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2">
                  <dt className="text-[#6B7280]">Skor Moiré FFT 2D (256×256)</dt>
                  <dd className="mt-0.5 font-mono-tabular font-semibold text-[#111827]">
                    {result.technicalEvidence.fftMoireScore !== null
                      ? `${Math.round(result.technicalEvidence.fftMoireScore * 100)}% (Puncak ${result.technicalEvidence.fftPeakProminence?.toFixed(1) ?? '-'}×)`
                      : 'N/A (Non-Gambar)'}
                  </dd>
                </div>

                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2">
                  <dt className="text-[#6B7280]">Tambalan RGB &amp; Baseline OCR</dt>
                  <dd className="mt-0.5 font-mono-tabular font-semibold text-[#111827]">
                    {result.technicalEvidence.rgbPatchMaxDelta !== null
                      ? `ΔRGB ${result.technicalEvidence.rgbPatchMaxDelta.toFixed(1)} · |Δy| ${result.technicalEvidence.baselineMaxDeltaPx?.toFixed(1) ?? '0.0'}px`
                      : 'Tidak diukur'}
                  </dd>
                </div>

                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2">
                  <dt className="text-[#6B7280]">EXIF Kamera &amp; Kronologi</dt>
                  <dd className="mt-0.5 font-mono-tabular font-semibold text-[#111827]">
                    {result.technicalEvidence.opticalCameraTags.length > 0
                      ? result.technicalEvidence.opticalCameraTags.slice(0, 2).join(', ')
                      : 'Nihil Tag Optik'}
                    {result.technicalEvidence.exifTimelineDeltaMin !== null &&
                    Math.abs(result.technicalEvidence.exifTimelineDeltaMin) > 10
                      ? ` · Δ${result.technicalEvidence.exifTimelineDeltaMin} mnt`
                      : ' · Waktu Sinkron'}
                  </dd>
                </div>

                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2">
                  <dt className="text-[#6B7280]">Status QRIS &amp; CRC-16</dt>
                  <dd
                    className={`mt-0.5 font-mono-tabular font-semibold ${
                      result.technicalEvidence.qrisCrcValid === false
                        ? 'text-[#DC2626]'
                        : result.technicalEvidence.qrisCrcValid === true
                          ? 'text-[#059669]'
                          : 'text-[#111827]'
                    }`}
                  >
                    {result.technicalEvidence.qrisCrcValid === null
                      ? 'Tidak Ada QRIS'
                      : result.technicalEvidence.qrisCrcValid
                        ? `Valid (${result.technicalEvidence.qrisCrcDetail ?? 'CRC OK'})`
                        : `Gagal (${result.technicalEvidence.qrisCrcDetail ?? 'Mismatch'})`}
                  </dd>
                </div>

                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2">
                  <dt className="text-[#6B7280]">Hash &amp; Biner / EOI Trailing</dt>
                  <dd className="mt-0.5 font-mono-tabular font-semibold text-[#111827]">
                    {result.magicByteInfo?.detectedFormat ?? 'Digital'} ·{' '}
                    {result.technicalEvidence.trailingBytesAfterEoi !== null
                      ? `${result.technicalEvidence.trailingBytesAfterEoi}B pasca-EOI`
                      : `SHA:${result.sha256Short}`}
                  </dd>
                </div>
              </dl>

              {aiProv && (
                <div className="rounded-xl border border-[#E5E7EB] bg-white px-3 py-2 space-y-1">
                  <div className="font-semibold text-[#111827]">
                    Forensik Provenance AI (SynthID / C2PA / IPTC)
                  </div>
                  <div className="font-mono-tabular text-[#6B7280]">
                    Kontainer diperiksa:{' '}
                    {aiProv.checkedContainers.length > 0
                      ? aiProv.checkedContainers.join(', ')
                      : 'Header & EXIF/XMP standar'}
                  </div>
                  {aiProv.matchedSignals.length > 0 && (
                    <div className="font-mono-tabular text-[#DC2626] font-semibold">
                      Sinyal AI: {aiProv.matchedSignals.join(', ')}
                    </div>
                  )}
                  <p className="text-[#6B7280] leading-snug">{aiProv.note}</p>
                </div>
              )}

              {result.technicalEvidence.hardOverrides.length > 0 && (
                <div className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[#DC2626]">
                  <div className="font-semibold">Hard Override Terpicu:</div>
                  <ul className="mt-0.5 list-disc list-inside space-y-0.5 font-mono-tabular">
                    {result.technicalEvidence.hardOverrides.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                </div>
              )}

              {result.technicalEvidence.recaptureSignals.length > 0 && (
                <div className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-3 py-2 text-[#D97706]">
                  <div className="font-semibold">Sinyal Foto Layar / Kronologi:</div>
                  <ul className="mt-0.5 list-disc list-inside space-y-0.5 font-mono-tabular">
                    {result.technicalEvidence.recaptureSignals.map((sig) => (
                      <li key={sig}>{sig}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
};
