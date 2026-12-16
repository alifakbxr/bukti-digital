import React, { useEffect, useState } from 'react';
import { Eye, FileText, ScanSearch, ZoomIn, ZoomOut } from 'lucide-react';
import type { VerificationResult } from '../types/verification';

interface PixelInspectorProps {
  result: VerificationResult;
}

export const PixelInspector: React.FC<PixelInspectorProps> = ({ result }) => {
  const [viewMode, setViewMode] = useState<'original' | 'roi'>(
    result.verdict === 'TERDETEKSI_EDITAN' ? 'roi' : 'original',
  );
  const [zoomed, setZoomed] = useState(false);

  useEffect(() => {
    setViewMode(result.verdict === 'TERDETEKSI_EDITAN' ? 'roi' : 'original');
    setZoomed(false);
  }, [result.id, result.verdict]);

  if (result.isPdf || result.isDocx || result.isApk || !result.imageUrl) {
    const docText = result.pdfInspection?.textPreview ?? result.docxInspection?.textPreview;
    const linkCount =
      (result.pdfInspection?.uris.length ?? 0) +
      (result.docxInspection?.uris.length ?? 0) +
      (result.apkInspection?.uris.length ?? 0);
    const kindLabel = result.isApk ? 'Paket APK Android' : result.isDocx ? 'Dokumen DOCX' : 'Dokumen PDF';

    return (
      <section
        aria-labelledby="inspector-heading"
        className="rounded-2xl border border-[#E5E7EB] bg-white p-4 space-y-3"
      >
        <h3 id="inspector-heading" className="text-[13px] font-bold text-[#111827]">
          Pemeriksa {kindLabel}
        </h3>
        <div className="rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] p-4 flex items-start gap-3">
          <FileText className="w-8 h-8 text-[#6B7280] shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0 space-y-1">
            <div className="text-[13px] font-semibold text-[#111827] truncate">
              {result.fileName}
            </div>
            <p className="text-[12px] text-[#6B7280] leading-relaxed">
              {result.isApk
                ? `Struktur arsip APK (${result.apkInspection?.entryCount ?? 0} entri), izin sensitif (${result.apkInspection?.dangerousPermissions.length ?? 0}), dan ${linkCount} URL non-aktif telah diperiksa 100% di RAM peramban Anda.`
                : `Signature biner, metadata XML/PDF pembuat dokumen, ${linkCount} tautan tersemat (non-aktif), dan sidik jari SHA-256 telah diperiksa 100% di peramban Anda.`}
            </p>
            {docText && (
              <div className="mt-2 rounded-lg border border-[#E5E7EB] bg-white p-2.5 text-[11px] text-[#111827] font-mono-tabular leading-relaxed">
                {docText}
              </div>
            )}
          </div>
        </div>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="inspector-heading"
      className="rounded-2xl border border-[#E5E7EB] bg-white p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 id="inspector-heading" className="text-[13px] font-bold text-[#111827]">
            Pemeriksa Visual Bukti
          </h3>
          {typeof result.elaHotspotRatio === 'number' && (
            <p className="text-[11px] text-[#6B7280] font-mono-tabular">
              Anomali piksel ELA: {(result.elaHotspotRatio * 100).toFixed(1)}%
            </p>
          )}
        </div>

        <button
          type="button"
          onClick={() => setZoomed((z) => !z)}
          aria-pressed={zoomed}
          aria-label={zoomed ? 'Perkecil tampilan bukti' : 'Perbesar tampilan bukti'}
          className="min-h-[36px] px-2.5 py-1 rounded-lg border border-[#E5E7EB] bg-[#FAFAFA] hover:bg-gray-100 text-[12px] font-semibold text-[#111827] inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
        >
          {zoomed ? (
            <>
              <ZoomOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Zoom 1x</span>
            </>
          ) : (
            <>
              <ZoomIn className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Perbesar 1.6x</span>
            </>
          )}
        </button>
      </div>

      {/* Mode Switcher */}
      <div
        role="group"
        aria-label="Mode tampilan pemeriksaan gambar"
        className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-gray-100 border border-[#E5E7EB]/60"
      >
        <button
          type="button"
          onClick={() => setViewMode('original')}
          aria-pressed={viewMode === 'original'}
          className={`min-h-[40px] px-2.5 py-1.5 rounded-lg text-[12px] font-semibold inline-flex items-center justify-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
            viewMode === 'original'
              ? 'bg-white text-[#111827] shadow-xs border border-[#E5E7EB]/80'
              : 'text-[#6B7280] hover:text-[#111827]'
          }`}
        >
          <Eye className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Gambar Asli</span>
        </button>

        <button
          type="button"
          onClick={() => setViewMode('roi')}
          aria-pressed={viewMode === 'roi'}
          className={`min-h-[40px] px-2.5 py-1.5 rounded-lg text-[12px] font-semibold inline-flex items-center justify-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
            viewMode === 'roi'
              ? 'bg-white text-[#111827] shadow-xs border border-[#E5E7EB]/80'
              : 'text-[#6B7280] hover:text-[#111827]'
          }`}
        >
          <ScanSearch className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Sorotan Piksel (ELA)</span>
        </button>
      </div>

      {/* Image Canvas Viewport */}
      <div
        data-testid="pixel-inspector-viewport"
        data-view-mode={viewMode}
        className="relative rounded-xl border border-[#E5E7EB] bg-[#111827] overflow-auto max-h-[420px] lg:max-h-[580px]"
      >
        <div
          className="relative mx-auto transition-transform duration-200 origin-top"
          style={{
            width: zoomed ? '160%' : '100%',
          }}
        >
          <img
            src={result.imageUrl}
            alt={`Pratinjau bukti transfer ${result.fileName}`}
            referrerPolicy="no-referrer"
            className={`w-full h-auto block transition-all duration-200 ${
              viewMode === 'roi' && result.elaImageUrl ? 'brightness-[0.55] contrast-110' : ''
            }`}
          />

          {/* Genuine Client-Side JPEG Re-compression ELA Heatmap Layer */}
          {viewMode === 'roi' && (
            <div aria-hidden="true" className="absolute inset-0 pointer-events-none">
              {result.elaImageUrl ? (
                <img
                  src={result.elaImageUrl}
                  alt=""
                  className="w-full h-full object-cover opacity-80"
                />
              ) : (
                <div
                  className="w-full h-full"
                  style={{
                    background:
                      result.verdict === 'TERDETEKSI_EDITAN'
                        ? 'radial-gradient(circle at 50% 34%, rgba(220,38,38,0.22) 0%, rgba(17,24,39,0.32) 68%)'
                        : 'radial-gradient(circle at 50% 38%, rgba(217,119,6,0.16) 0%, rgba(17,24,39,0.22) 70%)',
                  }}
                />
              )}

              {result.roiRegions.map((roi, idx) => {
                const isDanger = roi.severity === 'danger';
                return (
                  <div
                    key={`${roi.label}-${idx}`}
                    data-testid="roi-highlight-box"
                    className={`absolute rounded-lg border-2 ${
                      isDanger
                        ? 'border-[#EF4444] bg-[#EF4444]/15'
                        : 'border-[#F59E0B] bg-[#F59E0B]/10'
                    }`}
                    style={{
                      left: `${roi.x * 100}%`,
                      top: `${roi.y * 100}%`,
                      width: `${roi.width * 100}%`,
                      height: `${roi.height * 100}%`,
                    }}
                  >
                    <span
                      className={`absolute ${idx > 0 ? '-bottom-6 right-0' : '-top-6 left-0'} px-2 py-0.5 rounded text-[10px] font-bold whitespace-nowrap shadow-xs ${
                        isDanger ? 'bg-[#DC2626] text-white' : 'bg-[#D97706] text-white'
                      }`}
                    >
                      {roi.label}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <p className="text-[11px] text-[#6B7280] leading-snug">
        {viewMode === 'roi'
          ? 'Peta panas ELA (rekompresi JPEG kualitas 85%) menyorot area dengan perbedaan piksel tinggi. Area merah/oranye di sekitar nominal patut dicurigai.'
          : 'Menampilkan gambar asli yang diunggah. Ketuk "Sorotan Piksel (ELA)" untuk melihat peta perbedaan piksel.'}
      </p>
    </section>
  );
};
