import React, { useRef, useState } from 'react';
import {
  AlertCircle,
  Camera,
  CheckCircle2,
  Clock,
  FileUp,
  Lock,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';

interface UploadZoneProps {
  onFileSelected: (file: File) => void;
  errorMessage: string | null;
  svgBlockedWarning?: { title: string; body: string } | null;
  memoryWipedNotice?: string | null;
  onOpenPrivacyModal: () => void;
  isScanning?: boolean;
  rateLimitCountdown?: number | null;
}

const SUPPORTED_FORMAT_BADGES = ['JPG', 'PNG', 'WebP', 'PDF', 'DOCX', 'APK'] as const;

export const UploadZone: React.FC<UploadZoneProps> = ({
  onFileSelected,
  errorMessage,
  svgBlockedWarning = null,
  memoryWipedNotice,
  onOpenPrivacyModal,
  isScanning = false,
  rateLimitCountdown = null,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const cameraInputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);

  const isDisabled = isScanning || Boolean(rateLimitCountdown && rateLimitCountdown > 0);

  const handleFiles = (files: FileList | null) => {
    if (isDisabled || !files || files.length === 0) return;
    onFileSelected(files[0]);
  };

  return (
    <div className="max-w-2xl mx-auto space-y-4">
      {/* Interactive Privacy & Offline Trust Row */}
      <div className="flex flex-wrap items-center justify-center gap-2">
        <button
          type="button"
          onClick={onOpenPrivacyModal}
          className="min-h-[36px] inline-flex items-center gap-1.5 rounded-full border border-[#A7F3D0] bg-[#ECFDF5] hover:bg-emerald-100/70 px-3.5 py-1 text-[11px] sm:text-[12px] font-semibold text-[#059669] transition-colors cursor-pointer"
        >
          <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>100% Gratis • File Nggak Dikirim ke Server</span>
        </button>

        <span className="min-h-[36px] inline-flex items-center gap-1.5 rounded-full border border-[#E5E7EB] bg-white px-3.5 py-1 text-[11px] sm:text-[12px] font-semibold text-[#111827]">
          <WifiOff className="w-3.5 h-3.5 text-[#059669] shrink-0" aria-hidden="true" />
          <span>Bisa Dipakai Saat Offline / Mode Pesawat</span>
        </span>
      </div>

      {memoryWipedNotice && (
        <div
          role="status"
          data-testid="memory-wiped-banner"
          className="rounded-2xl border border-[#A7F3D0] bg-[#ECFDF5] px-4 py-2.5 flex items-center justify-center gap-2 text-[12px] font-semibold text-[#059669]"
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{memoryWipedNotice}</span>
        </div>
      )}

      {/* Main Upload Card */}
      <section aria-labelledby="upload-heading">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            handleFiles(e.dataTransfer.files);
          }}
          className={`rounded-2xl border bg-white p-6 sm:p-9 lg:p-10 transition-colors ${
            isDragging ? 'border-[#111827] bg-gray-50/90' : 'border-[#E5E7EB]'
          }`}
        >
          <div className="flex flex-col items-center text-center">
            <div className="w-14 h-14 rounded-2xl bg-[#FAFAFA] border border-[#E5E7EB] flex items-center justify-center mb-4">
              <FileUp className="w-6 h-6 text-[#111827]" strokeWidth={1.9} aria-hidden="true" />
            </div>

            <h2
              id="upload-heading"
              className="text-[20px] sm:text-[24px] font-bold text-[#111827] tracking-tight text-balance max-w-lg"
            >
              Cek Dulu Sebelum Percaya
            </h2>
            <p className="mt-2 text-[13px] sm:text-[14px] leading-relaxed text-[#6B7280] max-w-lg">
              Pastikan bukti transfer, QRIS, atau file dari WhatsApp benar-benar asli—bukan editan,
              buatan AI (SynthID), atau jebakan penipu.
            </p>

            {/* Supported Format Badges */}
            <div
              aria-label="Format file yang bisa dicek"
              className="mt-4 flex flex-wrap items-center justify-center gap-1.5"
            >
              {SUPPORTED_FORMAT_BADGES.map((fmt) => (
                <span
                  key={fmt}
                  className="px-2.5 py-0.5 rounded-md border border-[#E5E7EB] bg-[#FAFAFA] text-[11px] font-mono-tabular font-semibold text-[#111827]"
                >
                  {fmt}
                </span>
              ))}
            </div>
            <p className="mt-2 text-[12px] font-medium text-[#111827]">
              Pilih atau Tarik Bukti ke Sini
            </p>
            <p className="mt-1 text-[11px] text-[#6B7280] max-w-md leading-relaxed">
              Bisa cek foto struk transfer, screenshot m-banking, QRIS, dokumen PDF, atau file
              mencurigakan (maks 20 MB · file APK maks 35 MB).
            </p>

            <input
              ref={fileInputRef}
              data-testid="file-upload-input"
              type="file"
              disabled={isDisabled}
              accept=".jpg,.jpeg,.png,.webp,.pdf,.docx,.apk,image/jpeg,image/png,image/webp,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.android.package-archive"
              className="hidden"
              onChange={(e) => {
                handleFiles(e.target.files);
                e.currentTarget.value = '';
              }}
            />
            <input
              ref={cameraInputRef}
              type="file"
              disabled={isDisabled}
              accept="image/*"
              capture="environment"
              className="hidden"
              onChange={(e) => {
                handleFiles(e.target.files);
                e.currentTarget.value = '';
              }}
            />

            <div className="mt-6 w-full max-w-md grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                disabled={isDisabled}
                onClick={() => fileInputRef.current?.click()}
                className={`min-h-[48px] px-4 py-2.5 rounded-xl text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-all whitespace-nowrap ${
                  isDisabled
                    ? 'bg-gray-400 text-white cursor-not-allowed opacity-60'
                    : 'bg-[#111827] hover:bg-gray-800 active:scale-[0.99] text-white cursor-pointer'
                }`}
              >
                <FileUp className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Pilih File Bukti</span>
              </button>
              <button
                type="button"
                disabled={isDisabled}
                onClick={() => cameraInputRef.current?.click()}
                className={`min-h-[48px] px-4 py-2.5 rounded-xl border border-[#E5E7EB] text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-all whitespace-nowrap ${
                  isDisabled
                    ? 'bg-gray-100 text-[#6B7280] cursor-not-allowed opacity-60'
                    : 'bg-[#FAFAFA] hover:bg-gray-100 active:scale-[0.99] text-[#111827] cursor-pointer'
                }`}
              >
                <Camera className="w-4 h-4 shrink-0 text-[#6B7280]" aria-hidden="true" />
                <span>Ambil Foto</span>
              </button>
            </div>

            <p className="mt-4 text-[11px] text-[#059669] font-medium">
              Tenang, file cuma dicek langsung di HP/laptop kamu dan otomatis hilang saat halaman
              ditutup.
            </p>
          </div>
        </div>
      </section>

      {/* Dedicated Blocked SVG / XML Fraud Alert */}
      {svgBlockedWarning && (
        <div
          role="alert"
          data-testid="svg-blocked-alert"
          className="rounded-2xl border border-[#FECACA] bg-[#FEF2F2] p-4 flex items-start gap-3 text-[#DC2626]"
        >
          <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            <h3 className="text-[14px] font-bold leading-snug">{svgBlockedWarning.title}</h3>
            <p className="text-[13px] text-[#111827] leading-relaxed">{svgBlockedWarning.body}</p>
          </div>
        </div>
      )}

      {/* Rate-Limit Countdown Banner */}
      {rateLimitCountdown !== null && rateLimitCountdown > 0 && (
        <div
          role="status"
          data-testid="rate-limit-countdown-banner"
          className="rounded-2xl border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3 flex items-start gap-2.5 text-[#D97706]"
        >
          <Clock className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <p className="text-[13px] font-medium leading-snug">
            Kamu terlalu cepat mengunggah file. Tunggu{' '}
            <strong className="font-mono-tabular font-bold">{rateLimitCountdown} detik</strong>{' '}
            sebelum cek bukti berikutnya.
          </p>
        </div>
      )}

      {/* Error Alert */}
      {errorMessage && !svgBlockedWarning && !rateLimitCountdown && (
        <div
          role="alert"
          data-testid="upload-error-alert"
          className="rounded-2xl border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 flex items-start gap-2.5 text-[#DC2626]"
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <p className="text-[13px] font-medium leading-snug">{errorMessage}</p>
        </div>
      )}

      {/* Calm Support Note */}
      <div className="rounded-2xl border border-[#E5E7EB] bg-white px-4 py-3.5 flex items-start gap-3 text-[12px] text-[#6B7280] leading-relaxed">
        <ShieldCheck className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />
        <p>
          Bisa cek struk BCA, Mandiri, BRI, BNI/wondr, BSI, SeaBank, Bank Jago, QRIS, GoPay, DANA,
          OVO, gambar AI (Google SynthID, C2PA, ChatGPT, Midjourney), surat palsu PDF/DOCX, &amp;
          file jebakan <span className="font-mono-tabular font-semibold text-[#111827]">.apk</span>.
          Nomor rekening otomatis disensor sebelum kamu salin.
        </p>
      </div>
    </div>
  );
};
