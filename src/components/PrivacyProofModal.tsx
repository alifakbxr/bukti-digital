import React, { useEffect } from 'react';
import { CheckCircle2, Cpu, EyeOff, Lock, ShieldCheck, Trash2, WifiOff, X } from 'lucide-react';
import { enforceZeroStoragePolicy } from '../utils/memoryGuard';

interface PrivacyProofModalProps {
  isOpen: boolean;
  onClose: () => void;
  hasActiveMemoryData: boolean;
  onWipeMemoryNow: () => void;
}

export const PrivacyProofModal: React.FC<PrivacyProofModalProps> = ({
  isOpen,
  onClose,
  hasActiveMemoryData,
  onWipeMemoryNow,
}) => {
  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const audit = enforceZeroStoragePolicy();

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/45 backdrop-blur-xs p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="privacy-proof-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-md rounded-t-3xl sm:rounded-2xl bg-white border border-[#E5E7EB] p-5 shadow-xl space-y-4 max-h-[90vh] overflow-y-auto">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] flex items-center justify-center shrink-0">
              <ShieldCheck className="w-5 h-5 text-[#059669]" aria-hidden="true" />
            </div>
            <div>
              <h2 id="privacy-proof-modal-title" className="text-[16px] font-bold text-[#111827]">
                Bukti Privasi (Zero-Storage)
              </h2>
              <p className="text-[12px] text-[#059669] font-medium mt-0.5">
                100% Gratis • Tanpa Batas • Privasi E2E di RAM
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Tutup jendela bukti privasi"
            className="min-h-[40px] min-w-[40px] rounded-xl hover:bg-gray-100 flex items-center justify-center text-[#6B7280] hover:text-[#111827] transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        {/* 3 Core Guarantees in Plain Language */}
        <ul className="space-y-2.5">
          <li className="rounded-2xl border border-[#E5E7EB] bg-[#FAFAFA] p-3.5 flex items-start gap-3">
            <WifiOff className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="text-[13px] font-bold text-[#111827]">
                1. File tidak pernah dikirim ke internet/server
              </div>
              <p className="mt-0.5 text-[12px] text-[#6B7280] leading-relaxed">
                Seluruh pemeriksaan piksel, QRIS, OCR, dokumen, dan APK berjalan lokal di
                perangkatmu—bisa dites langsung dalam mode pesawat / offline.
              </p>
            </div>
          </li>

          <li className="rounded-2xl border border-[#E5E7EB] bg-[#FAFAFA] p-3.5 flex items-start gap-3">
            <Cpu className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="text-[13px] font-bold text-[#111827]">
                2. Nol data di penyimpanan browser (0 key)
              </div>
              <p className="mt-0.5 text-[12px] text-[#6B7280] leading-relaxed">
                Aplikasi tidak menulis satu pun data ke{' '}
                <span className="font-mono-tabular">localStorage</span>,{' '}
                <span className="font-mono-tabular">sessionStorage</span>, maupun database. Begitu
                tab ditutup, seluruh jejak RAM langsung hilang.
              </p>
            </div>
          </li>

          <li className="rounded-2xl border border-[#E5E7EB] bg-[#FAFAFA] p-3.5 flex items-start gap-3">
            <EyeOff className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="text-[13px] font-bold text-[#111827]">
                3. Sensor otomatis rekening &amp; netralisasi URL
              </div>
              <p className="mt-0.5 text-[12px] text-[#6B7280] leading-relaxed">
                Nomor rekening 9–20 digit otomatis disensor (misal{' '}
                <span className="font-mono-tabular font-semibold text-[#111827]">5420••••91</span>)
                dan tautan berbahaya dari PDF/QR/APK dinonaktifkan agar tidak bisa terklik.
              </p>
            </div>
          </li>
        </ul>

        {/* Live Browser Storage & RAM Audit */}
        <div
          data-testid="privacy-audit-box"
          className="rounded-2xl border border-[#A7F3D0] bg-[#ECFDF5]/60 p-3.5 space-y-2 text-[11px]"
        >
          <div className="flex items-center justify-between gap-2 font-bold text-[#059669]">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              Audit Penyimpanan Browser Saat Ini
            </span>
            <span className="font-mono-tabular">
              {audit.compliant ? 'PATUH ZERO-STORAGE' : 'DIPERIKSA'}
            </span>
          </div>

          <div className="grid grid-cols-3 gap-1.5 text-[#111827] font-mono-tabular">
            <div className="rounded-lg bg-white/85 border border-[#A7F3D0]/70 px-2.5 py-1.5">
              <div className="text-[10px] text-[#6B7280] font-sans">localStorage</div>
              <div className="font-semibold">{audit.localStorageKeys.length} key</div>
            </div>
            <div className="rounded-lg bg-white/85 border border-[#A7F3D0]/70 px-2.5 py-1.5">
              <div className="text-[10px] text-[#6B7280] font-sans">sessionStorage</div>
              <div className="font-semibold">{audit.sessionStorageCount} item</div>
            </div>
            <div className="rounded-lg bg-white/85 border border-[#A7F3D0]/70 px-2.5 py-1.5">
              <div className="text-[10px] text-[#6B7280] font-sans">Blob URL</div>
              <div className="font-semibold">{audit.activeBlobUrls} aktif</div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 text-[#059669] font-medium">
            <Lock className="w-3 h-3 shrink-0" aria-hidden="true" />
            <span>
              {hasActiveMemoryData
                ? '1 hasil aktif di RAM sementara (otomatis hilang saat tab ditutup).'
                : 'RAM bersih — tidak ada gambar atau teks transaksi di memori.'}
            </span>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-2">
          {hasActiveMemoryData && (
            <button
              type="button"
              onClick={() => {
                onWipeMemoryNow();
                onClose();
              }}
              className="flex-1 min-h-[44px] px-3.5 py-2 rounded-xl border border-[#FECACA] bg-[#FEF2F2] hover:bg-red-100/70 text-[#DC2626] text-[12px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <Trash2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Bersihkan Memori Sekarang</span>
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="flex-1 min-h-[44px] px-4 py-2 rounded-xl bg-[#111827] hover:bg-gray-800 text-white text-[13px] font-semibold transition-colors cursor-pointer"
          >
            Mengerti
          </button>
        </div>
      </div>
    </div>
  );
};
