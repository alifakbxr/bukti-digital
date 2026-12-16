import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, Copy, Lock, RotateCcw, Trash2, WifiOff } from 'lucide-react';
import { FraudRadarCard } from './components/FraudRadarCard';
import { Header, type ActiveTab } from './components/Header';
import { PixelInspector } from './components/PixelInspector';
import { PrivacyProofModal } from './components/PrivacyProofModal';
import { ReceiptBreakdown } from './components/ReceiptBreakdown';
import { ScanningState } from './components/ScanningState';
import { SealStudio } from './components/SealStudio';
import { UploadZone } from './components/UploadZone';
import { VerdictCard } from './components/VerdictCard';
import { useOnlineStatus, usePWAInstall } from './hooks/usePWAInstall';
import { rateLimiter } from './security/rateLimiter';
import { verifyReceiptFile } from './services/verifyService';
import type { VerificationResult } from './types/verification';
import {
  buildWhatsAppSummary,
  copyTextReliably,
  validateUploadFile,
} from './utils/forensicHelpers';
import {
  enforceZeroStoragePolicy,
  revokeAllTrackedObjectUrls,
  wipeVerificationResultMemory,
} from './utils/memoryGuard';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('cek');
  const [isPrivacyModalOpen, setIsPrivacyModalOpen] = useState(false);
  const [showIosGuide, setShowIosGuide] = useState(false);

  const [scanStep, setScanStep] = useState<number>(0);
  const [scanningFileName, setScanningFileName] = useState<string>('');
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [rateLimitCountdown, setRateLimitCountdown] = useState<number | null>(null);
  const [memoryWipedNotice, setMemoryWipedNotice] = useState<string | null>(null);
  const [copiedWa, setCopiedWa] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const resultRef = useRef<VerificationResult | null>(null);
  resultRef.current = result;

  const isOnline = useOnlineStatus();
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 2600);
  }, []);

  // Live countdown timer for rate limit or anti-fuzzing cooldown
  useEffect(() => {
    if (rateLimitCountdown === null || rateLimitCountdown <= 0) return;
    const interval = setInterval(() => {
      setRateLimitCountdown((prev) => {
        if (prev === null || prev <= 1) return null;
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(interval);
  }, [rateLimitCountdown]);

  // Enforce zero-storage policy on boot & wipe all RAM references on tab close/refresh
  useEffect(() => {
    enforceZeroStoragePolicy();
    const handleTabTeardown = () => {
      wipeVerificationResultMemory(resultRef.current);
      resultRef.current = null;
      revokeAllTrackedObjectUrls();
      enforceZeroStoragePolicy();
      setResult(null);
      setScanningFileName('');
      setRateLimitCountdown(null);
    };
    window.addEventListener('pagehide', handleTabTeardown);
    window.addEventListener('beforeunload', handleTabTeardown);
    return () => {
      window.removeEventListener('pagehide', handleTabTeardown);
      window.removeEventListener('beforeunload', handleTabTeardown);
      handleTabTeardown();
    };
  }, []);

  const handleInstallPwa = async () => {
    if (isInstallable) {
      await install();
      return;
    }
    if (isIOS) {
      setShowIosGuide(true);
    }
  };

  const handleFileSelected = async (file: File) => {
    setErrorMsg(null);
    setMemoryWipedNotice(null);

    // 1. Sliding window & cooldown check
    const rateCheck = rateLimiter.checkRateLimit();
    if (!rateCheck.allowed) {
      if (rateCheck.waitSeconds) {
        setRateLimitCountdown(rateCheck.waitSeconds);
      }
      setErrorMsg(rateCheck.reason ?? 'Batas frekuensi pemindaian tercapai.');
      return;
    }

    // 2. Validate file format & resource limits
    const check = validateUploadFile(file);
    if (!check.valid) {
      const inv = rateLimiter.recordInvalidAttempt();
      if (!inv.allowed && inv.waitSeconds) {
        setRateLimitCountdown(inv.waitSeconds);
        setErrorMsg(inv.reason ?? 'Terlalu banyak percobaan berkas tidak valid.');
      } else {
        setErrorMsg(check.error ?? 'File tidak valid.');
      }
      return;
    }

    // 3. Concurrency Mutex check
    if (rateLimiter.isBusy() || scanStep > 0) {
      setErrorMsg('Pemeriksaan berkas lain sedang berjalan. Mohon tunggu proses selesai.');
      return;
    }

    wipeVerificationResultMemory(resultRef.current);
    setResult(null);
    setScanningFileName(file.name);
    setScanStep(1);

    try {
      const verification = await verifyReceiptFile(file, (step) => setScanStep(step));
      setResult(verification);
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : 'Terjadi kendala saat membaca berkas. Silakan coba lagi.';
      setErrorMsg(msg);
      const rl = rateLimiter.checkRateLimit();
      if (!rl.allowed && rl.waitSeconds) {
        setRateLimitCountdown(rl.waitSeconds);
      }
    } finally {
      setScanStep(0);
      setScanningFileName('');
    }
  };

  const handleCopyWhatsApp = async () => {
    if (!result) return;
    const summary = buildWhatsAppSummary(result);
    const ok = await copyTextReliably(summary);
    if (ok) {
      setCopiedWa(true);
      showToast('Ringkasan WA disalin (nomor rekening tersensor).');
      setTimeout(() => setCopiedWa(false), 2200);
    } else {
      showToast('Gagal menyalin ke clipboard.');
    }
  };

  const handleWipeAndReset = useCallback(
    (showConfirmation: boolean = true) => {
      wipeVerificationResultMemory(resultRef.current);
      resultRef.current = null;
      revokeAllTrackedObjectUrls();
      enforceZeroStoragePolicy();
      setResult(null);
      setScanningFileName('');
      setErrorMsg(null);
      setRateLimitCountdown(null);
      setCopiedWa(false);
      if (showConfirmation) {
        const msg =
          'Memori RAM dibersihkan — pratinjau gambar, teks OCR, & rincian bukti telah dihapus.';
        setMemoryWipedNotice(msg);
        showToast('Memori RAM dibersihkan sepenuhnya.');
      } else {
        setMemoryWipedNotice(null);
      }
    },
    [showToast],
  );

  const handleOverrideBank = (bankLabel: string) => {
    setResult((prev) =>
      prev
        ? {
            ...prev,
            receipt: {
              ...prev.receipt,
              bank: bankLabel,
            },
          }
        : prev,
    );
  };

  return (
    <div className="min-h-screen w-full bg-[#FAFAFA] flex flex-col">
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onOpenPrivacyModal={() => setIsPrivacyModalOpen(true)}
        canInstallPwa={!isInstalled && isInstallable}
        isIosPwa={!isInstalled && isIOS}
        onInstallPwa={handleInstallPwa}
      />

      {/* Offline Banner */}
      {!isOnline && (
        <div className="w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 pt-3">
          <div
            role="status"
            className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2 flex items-center gap-2 text-[12px] font-medium text-[#D97706]"
          >
            <WifiOff className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Sedang offline — seluruh pemeriksaan RAM lokal &amp; segel tetap berjalan.</span>
          </div>
        </div>
      )}

      <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-5 sm:py-7 lg:py-8">
        {activeTab === 'cek' ? (
          scanStep > 0 ? (
            <div className="max-w-xl mx-auto">
              <ScanningState currentStep={scanStep} fileName={scanningFileName} />
            </div>
          ) : result ? (
            <div className="space-y-4 pb-20 lg:pb-0">
              {/* RAM-Only Zero-Storage Bar + Instant Memory Wipe */}
              <div className="rounded-2xl border border-[#A7F3D0] bg-[#ECFDF5]/80 px-3.5 sm:px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5">
                <button
                  type="button"
                  onClick={() => setIsPrivacyModalOpen(true)}
                  className="inline-flex items-center gap-2 text-[12px] font-semibold text-[#059669] hover:underline text-left cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    100% Milikmu • Diproses di RAM Perangkat • Tidak Disimpan di Server maupun Browser
                  </span>
                </button>

                <button
                  type="button"
                  data-testid="wipe-memory-btn"
                  onClick={() => handleWipeAndReset(true)}
                  className="min-h-[36px] px-3 py-1.5 rounded-xl bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[#DC2626] text-[12px] font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>Bersihkan Memori Sekarang</span>
                </button>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 lg:gap-6 items-start">
                <div className="lg:col-span-6 space-y-4">
                  <VerdictCard result={result} />
                  <FraudRadarCard alerts={result.fraudAlerts} />
                  <ReceiptBreakdown
                    receipt={result.receipt}
                    onOverrideBank={handleOverrideBank}
                  />

                  {/* Desktop/Large-Screen Inline Action Bar */}
                  <div className="hidden lg:flex items-center gap-3 pt-1">
                    <button
                      type="button"
                      onClick={handleCopyWhatsApp}
                      className="flex-1 min-h-[48px] px-4 py-2.5 rounded-xl bg-[#111827] hover:bg-gray-800 active:scale-[0.99] text-white text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-all whitespace-nowrap cursor-pointer"
                    >
                      {copiedWa ? (
                        <>
                          <Check className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                          <span>Tersalin ke WA</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span>Salin Ringkasan WA</span>
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => handleWipeAndReset(false)}
                      className="min-h-[48px] px-4 py-2.5 rounded-xl bg-white hover:bg-gray-50 border border-[#E5E7EB] text-[#111827] text-[13px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <RotateCcw className="w-4 h-4 text-[#6B7280] shrink-0" aria-hidden="true" />
                      <span>Hapus dari Memori &amp; Cek File Lain</span>
                    </button>
                  </div>
                </div>

                <div className="lg:col-span-6 lg:sticky lg:top-6">
                  <PixelInspector result={result} />
                </div>
              </div>
            </div>
          ) : (
            <UploadZone
              onFileSelected={handleFileSelected}
              errorMessage={errorMsg}
              memoryWipedNotice={memoryWipedNotice}
              onOpenPrivacyModal={() => setIsPrivacyModalOpen(true)}
              isScanning={scanStep > 0}
              rateLimitCountdown={rateLimitCountdown}
            />
          )
        ) : (
          <SealStudio onNotify={showToast} />
        )}
      </main>

      {/* Mobile & Tablet Sticky Bottom Action Bar for Cek Bukti Result */}
      {activeTab === 'cek' && result && scanStep === 0 && (
        <div className="lg:hidden sticky bottom-0 z-20 w-full bg-white/95 backdrop-blur-md border-t border-[#E5E7EB] px-4 sm:px-6 py-3">
          <div className="max-w-2xl mx-auto flex items-center gap-2.5">
            <button
              type="button"
              onClick={handleCopyWhatsApp}
              className="flex-1 min-h-[46px] px-4 py-2.5 rounded-xl bg-[#111827] hover:bg-gray-800 active:scale-[0.99] text-white text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-all whitespace-nowrap cursor-pointer"
            >
              {copiedWa ? (
                <>
                  <Check className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                  <span>Tersalin ke WA</span>
                </>
              ) : (
                <>
                  <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>Salin Ringkasan WA</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => handleWipeAndReset(false)}
              className="min-h-[46px] px-3.5 py-2.5 rounded-xl bg-[#FAFAFA] hover:bg-gray-100 border border-[#E5E7EB] text-[#111827] text-[12px] sm:text-[13px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4 text-[#6B7280] shrink-0" aria-hidden="true" />
              <span>Hapus dari Memori &amp; Cek File Lain</span>
            </button>
          </div>
        </div>
      )}

      {/* Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-20 lg:bottom-6 left-1/2 -translate-x-1/2 z-50 px-4 py-2.5 rounded-xl bg-[#111827] text-white text-[12px] font-medium shadow-lg whitespace-nowrap"
        >
          {toast}
        </div>
      )}

      {/* Bukti Privasi (Zero-Storage) Modal */}
      <PrivacyProofModal
        isOpen={isPrivacyModalOpen}
        onClose={() => setIsPrivacyModalOpen(false)}
        hasActiveMemoryData={Boolean(result)}
        onWipeMemoryNow={() => handleWipeAndReset(true)}
      />

      {/* iOS Safari Install Guide Modal */}
      {showIosGuide && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="ios-install-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowIosGuide(false);
          }}
        >
          <div className="w-full max-w-sm rounded-2xl bg-white border border-[#E5E7EB] p-5 shadow-xl space-y-3">
            <h2 id="ios-install-title" className="text-[15px] font-bold text-[#111827]">
              Pasang di iPhone / iPad
            </h2>
            <p className="text-[13px] text-[#6B7280] leading-relaxed">
              1. Ketuk tombol <strong className="text-[#111827]">Bagikan (Share)</strong> di Safari.
              <br />
              2. Gulir ke bawah lalu pilih{' '}
              <strong className="text-[#111827]">Tambahkan ke Layar Utama</strong>.
            </p>
            <button
              type="button"
              onClick={() => setShowIosGuide(false)}
              className="w-full min-h-[44px] rounded-xl bg-[#111827] text-white text-[13px] font-semibold cursor-pointer"
            >
              Tutup
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
