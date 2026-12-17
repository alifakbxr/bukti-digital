import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileUp,
  Info,
  Lock,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { createSealedImage, type SealResult } from '../services/verifyService';
import {
  copyTextBulletproof,
  triggerDataUrlDownloadOrFallback,
} from '../utils/browserCompat';
import { validateUploadFile } from '../utils/forensicHelpers';
import { fileToRamImageDataUrl, zeroizeBuffer } from '../utils/memoryGuard';

interface SealStudioProps {
  onNotify: (message: string) => void;
}

export const SealStudio: React.FC<SealStudioProps> = ({ onNotify }) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [sourceUrl, setSourceUrl] = useState<string | null>(null);
  const [sourceBytes, setSourceBytes] = useState<ArrayBuffer | null>(null);
  const [sourceName, setSourceName] = useState<string>('foto_bukti.png');
  const [note, setNote] = useState<string>('');
  const [sealResult, setSealResult] = useState<SealResult | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedCode, setCopiedCode] = useState(false);
  const [pressAndHoldHint, setPressAndHoldHint] = useState(false);
  const [manualCopyCode, setManualCopyCode] = useState<string | null>(null);

  const bytesRef = useRef<ArrayBuffer | null>(null);
  bytesRef.current = sourceBytes;

  const handleClearSealMemory = useCallback(
    (notify: boolean = true) => {
      zeroizeBuffer(bytesRef.current);
      bytesRef.current = null;
      setSourceBytes(null);
      setSourceUrl(null);
      setSealResult(null);
      setNote('');
      setError(null);
      setCopiedCode(false);
      setPressAndHoldHint(false);
      setManualCopyCode(null);
      if (notify) {
        onNotify('Foto & tanda segel dibersihkan dari perangkat.');
      }
    },
    [onNotify],
  );

  // Auto-wipe seal memory on tab close / pagehide / unmount
  useEffect(() => {
    const onExit = () => {
      zeroizeBuffer(bytesRef.current);
      bytesRef.current = null;
    };
    window.addEventListener('pagehide', onExit);
    window.addEventListener('beforeunload', onExit);
    return () => {
      window.removeEventListener('pagehide', onExit);
      window.removeEventListener('beforeunload', onExit);
      onExit();
    };
  }, []);

  // Re-generate sealed canvas whenever source image or note changes
  useEffect(() => {
    if (!sourceUrl || !sourceBytes) {
      setSealResult(null);
      return;
    }

    let cancelled = false;
    setIsProcessing(true);
    setError(null);

    const timer = setTimeout(() => {
      createSealedImage(sourceUrl, sourceBytes, note)
        .then((res) => {
          if (!cancelled) {
            setSealResult(res);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setError(err instanceof Error ? err.message : 'Gagal membuat segel gambar.');
          }
        })
        .finally(() => {
          if (!cancelled) setIsProcessing(false);
        });
    }, 120);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [sourceUrl, sourceBytes, note]);

  const handleFileSelect = async (file: File) => {
    const check = validateUploadFile(file);
    if (!check.valid) {
      setError(check.error ?? 'File tidak valid.');
      return;
    }
    if (check.isPdf || check.isDocx || check.isApk) {
      setError('Segel Bukti mendukung foto JPG, PNG, atau WebP.');
      return;
    }

    setError(null);
    setPressAndHoldHint(false);
    setManualCopyCode(null);
    try {
      zeroizeBuffer(bytesRef.current);
      const buffer = await file.arrayBuffer();
      const { dataUrl } = await fileToRamImageDataUrl(file, 1440);
      setSourceName(file.name);
      setSourceBytes(buffer);
      setSourceUrl(dataUrl);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal membaca gambar di perangkat.');
    }
  };

  const handleDownload = () => {
    if (!sealResult) return;
    const baseName = sourceName.replace(/\.[^.]+$/, '');
    const fileName = `${baseName}_bersegel_${sealResult.sha256Short}.png`;
    const res = triggerDataUrlDownloadOrFallback(sealResult.stampedDataUrl, fileName);

    if (res.downloadTriggered) {
      setPressAndHoldHint(false);
      onNotify('Gambar bersegel berhasil disimpan.');
    } else if (res.requiresPressAndHold) {
      setPressAndHoldHint(true);
      onNotify('Tekan & tahan gambar pratinjau untuk menyimpan ke galeri.');
    }
  };

  const handleCopyCode = async () => {
    if (!sealResult) return;
    const res = await copyTextBulletproof(sealResult.verificationCode);
    if (res.success) {
      setCopiedCode(true);
      setManualCopyCode(null);
      onNotify('Kode segel disalin.');
      setTimeout(() => setCopiedCode(false), 2000);
    } else if (res.requiresModalFallback) {
      setManualCopyCode(sealResult.verificationCode);
      onNotify('Silakan pilih & salin kode secara manual.');
    } else {
      onNotify('Gagal menyalin kode.');
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 lg:gap-6 items-start">
      {/* Intro & Upload Box */}
      <section className="lg:col-span-5 rounded-2xl border border-[#E5E7EB] bg-white p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5 text-[#059669]" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-[16px] font-bold text-[#111827]">Tandai Foto Sebelum Dikirim</h2>
            <p className="mt-1 text-[12px] sm:text-[13px] text-[#6B7280] leading-relaxed">
              Tambahkan stempel jam WIB dan kode unik asli pada foto paket, kamar kos, atau bukti
              transfer supaya tidak mudah dipalsukan orang lain.
            </p>
          </div>
        </div>

        <input
          ref={fileInputRef}
          data-testid="seal-file-input"
          type="file"
          accept="image/jpeg,image/png,image/webp"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void handleFileSelect(f);
            e.currentTarget.value = '';
          }}
        />

        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="w-full min-h-[48px] px-4 py-2.5 rounded-xl bg-[#111827] hover:bg-gray-800 text-white text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap cursor-pointer"
        >
          <FileUp className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{sourceUrl ? 'Ganti Foto / Gambar' : 'Pilih Foto / Gambar'}</span>
        </button>

        {error && (
          <p role="alert" className="text-[12px] font-medium text-[#DC2626]">
            {error}
          </p>
        )}

        <div>
          <label
            htmlFor="seal-note-input"
            className="block text-[12px] font-semibold text-[#111827] mb-1.5"
          >
            Catatan Singkat (Opsional)
          </label>
          <input
            id="seal-note-input"
            type="text"
            maxLength={72}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Contoh: Paket Order #1042 - Sebelum Kirim"
            className="w-full min-h-[44px] px-3.5 py-2 rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] text-[13px] text-[#111827] placeholder:text-[#6B7280]/70 focus:outline-none focus:ring-2 focus:ring-[#111827]/20 focus:border-[#111827]"
          />
        </div>

        <div className="rounded-xl border border-[#A7F3D0] bg-[#ECFDF5]/60 px-3.5 py-2.5 flex items-start gap-2 text-[11px] text-[#059669] leading-relaxed">
          <Lock className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
          <span>
            Stempel waktu WIB dan kode unik dibuat langsung di perangkat kamu—foto tidak pernah
            dikirim ke server mana pun.
          </span>
        </div>

        {sourceUrl && (
          <button
            type="button"
            onClick={() => handleClearSealMemory(true)}
            className="w-full min-h-[42px] px-3 py-2 rounded-xl border border-[#FECACA] bg-[#FEF2F2] hover:bg-red-100/70 text-[#DC2626] text-[12px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Hapus Foto dari Layar</span>
          </button>
        )}
      </section>

      {/* Canvas Preview & Export Card */}
      <div className="lg:col-span-7">
        {sealResult ? (
          <section
            aria-labelledby="seal-preview-heading"
            className="rounded-2xl border border-[#E5E7EB] bg-white p-5 space-y-4"
          >
            <div className="flex items-center justify-between gap-2">
              <h3 id="seal-preview-heading" className="text-[14px] font-bold text-[#111827]">
                Hasil Foto Bersegel
              </h3>
              {isProcessing && (
                <span className="inline-flex items-center gap-1 text-[11px] text-[#6B7280]">
                  <RefreshCw className="w-3 h-3 animate-spin" aria-hidden="true" />
                  Memperbarui...
                </span>
              )}
            </div>

            <div className="rounded-xl overflow-hidden border border-[#E5E7EB] bg-gray-100">
              <img
                src={sealResult.stampedDataUrl}
                alt="Pratinjau foto dengan stempel waktu WIB dan kode segel"
                referrerPolicy="no-referrer"
                className="w-full h-auto block"
              />
            </div>

            {pressAndHoldHint && (
              <div
                role="status"
                data-testid="press-and-hold-hint"
                className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] p-3 flex items-start gap-2 text-[12px] text-[#D97706]"
              >
                <Info className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <p className="leading-snug text-[#111827]">
                  Browser bawaan aplikasi chat membatasi unduhan otomatis.{' '}
                  <strong>Tekan dan tahan gambar di atas</strong> lalu pilih{' '}
                  <strong>Simpan Gambar</strong> ke galeri HP kamu.
                </p>
              </div>
            )}

            <div className="rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] p-3.5 space-y-1">
              <div className="text-[11px] font-semibold text-[#6B7280]">
                Kode Keaslian Foto
              </div>
              <div
                data-testid="seal-verification-code"
                className="text-[12px] font-mono-tabular font-semibold text-[#111827] break-all select-all"
              >
                {sealResult.verificationCode}
              </div>
            </div>

            {manualCopyCode && (
              <div className="rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] p-3 space-y-1.5">
                <div className="text-[11px] font-semibold text-[#111827]">
                  Salin kode di bawah ini secara manual:
                </div>
                <input
                  type="text"
                  readOnly
                  value={manualCopyCode}
                  onFocus={(e) => e.currentTarget.select()}
                  className="w-full px-2.5 py-2 rounded-lg border border-[#E5E7EB] bg-white text-[12px] font-mono-tabular text-[#111827]"
                />
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={handleDownload}
                className="min-h-[46px] px-4 py-2.5 rounded-xl bg-[#059669] hover:bg-emerald-700 text-white text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap cursor-pointer"
              >
                <Download className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Simpan Gambar Bersegel</span>
              </button>

              <button
                type="button"
                onClick={handleCopyCode}
                className="min-h-[46px] px-4 py-2.5 rounded-xl bg-white hover:bg-gray-50 border border-[#E5E7EB] text-[#111827] text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap cursor-pointer"
              >
                {copiedCode ? (
                  <>
                    <Check className="w-4 h-4 text-[#059669] shrink-0" aria-hidden="true" />
                    <span>Kode Disalin</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-4 h-4 text-[#6B7280] shrink-0" aria-hidden="true" />
                    <span>Salin Kode Segel</span>
                  </>
                )}
              </button>
            </div>
          </section>
        ) : (
          <section
            aria-label="Panduan pratinjau segel bukti"
            className="rounded-2xl border border-dashed border-[#E5E7EB] bg-white/70 p-6 sm:p-10 text-center space-y-2.5"
          >
            <div className="w-12 h-12 rounded-2xl bg-[#FAFAFA] border border-[#E5E7EB] flex items-center justify-center mx-auto">
              <ShieldCheck className="w-6 h-6 text-[#6B7280]" aria-hidden="true" />
            </div>
            <h3 className="text-[15px] font-bold text-[#111827]">
              Hasil Foto Bersegel Muncul di Sini
            </h3>
            <p className="text-[13px] text-[#6B7280] max-w-sm mx-auto leading-relaxed">
              Pilih foto paket, kamar kos, atau bukti transfer (JPG, PNG, WebP) untuk memberi
              stempel waktu WIB dan kode keaslian langsung di gambar.
            </p>
          </section>
        )}
      </div>
    </div>
  );
};
