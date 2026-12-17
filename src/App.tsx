import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy, ExternalLink, Lock, RotateCcw, Trash2, WifiOff, X } from 'lucide-react';
import { FraudRadarCard } from './components/FraudRadarCard';
import { Header, type ActiveTab } from './components/Header';
import { PixelInspector } from './components/PixelInspector';
import { PrivacyProofModal } from './components/PrivacyProofModal';
import { ReceiptBreakdown } from './components/ReceiptBreakdown';
import { ScanningState } from './components/ScanningState';
import { SealStudio } from './components/SealStudio';
import { UploadZone } from './components/UploadZone';
import { VerdictCard } from './components/VerdictCard';
import { SvgBlockedError } from './forensics/pipeline';
import { useOnlineStatus, usePWAInstall } from './hooks/usePWAInstall';
import { rateLimiter } from './security/rateLimiter';
import { verifyReceiptFile } from './services/verifyService';
import type { VerificationResult } from './types/verification';
import { copyTextBulletproof, detectInAppBrowser } from './utils/browserCompat';
import {
  buildWhatsAppSummary,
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
  const [dismissInAppTip, setDismissInAppTip] = useState(false);

  const [scanStep, setScanStep] = useState<number>(0);
  const [scanningFileName, setScanningFileName] = useState<string>('');
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [svgBlockedWarning, setSvgBlockedWarning] = useState<{
    title: string;
    body: string;
  } | null>(null);
  const [rateLimitCountdown, setRateLimitCountdown] = useState<number | null>(null);
  const [memoryWipedNotice, setMemoryWipedNotice] = useState<string | null>(null);
  const [copiedWa, setCopiedWa] = useState(false);
  const [copyFallbackText, setCopyFallbackText] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const resultRef = useRef<VerificationResult | null>(null);
  resultRef.current = result;

  const isOnline = useOnlineStatus();
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const inAppInfo = useMemo(() => detectInAppBrowser(), []);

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
      setSvgBlockedWarning(null);
      setCopyFallbackText(null);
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
    setSvgBlockedWarning(null);
    setMemoryWipedNotice(null);

    // 1. Sliding window & cooldown check
    const rateCheck = rateLimiter.checkRateLimit();
    if (!rateCheck.allowed) {
      if (rateCheck.waitSeconds) {
        setRateLimitCountdown(rateCheck.waitSeconds);
      }
      setErrorMsg(rateCheck.reason ?? 'Batas frekuensi pengecekan tercapai.');
      return;
    }

    // 2. Validate file format & resource limits
    const check = validateUploadFile(file);
    if (!check.valid) {
      if (/svg/i.test(file.name) || file.type === 'image/svg+xml') {
        setSvgBlockedWarning({
          title: 'Format SVG Terdeteksi — Bukan Bukti Transfer Asli',
          body: 'Bank dan e-wallet di Indonesia tidak pernah mengeluarkan bukti transfer berformat vektor (.svg). File SVG yang dikirim lewat chat sering dipakai untuk memalsukan struk atau menyisipkan skrip berbahaya.',
        });
        return;
      }
      const inv = rateLimiter.recordInvalidAttempt();
      if (!inv.allowed && inv.waitSeconds) {
        setRateLimitCountdown(inv.waitSeconds);
        setErrorMsg(inv.reason ?? 'Terlalu banyak percobaan file tidak valid.');
      } else {
        setErrorMsg(check.error ?? 'File tidak valid.');
      }
      return;
    }

    // 3. Concurrency Mutex check
    if (rateLimiter.isBusy() || scanStep > 0) {
      setErrorMsg('Pemeriksaan file lain sedang berjalan. Tunggu sebentar ya.');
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
      if (err instanceof SvgBlockedError) {
        setSvgBlockedWarning({
          title: err.title,
          body: err.body,
        });
      } else {
        const msg =
          err instanceof Error && err.message
            ? err.message
            : 'Terjadi kendala saat membaca file ini. Silakan coba lagi.';
        setErrorMsg(msg);
      }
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
    const copyRes = await copyTextBulletproof(summary);
    if (copyRes.success) {
      setCopiedWa(true);
      showToast('Ringkasan disalin (nomor rekening tersensor).');
      setTimeout(() => setCopiedWa(false), 2200);
    } else if (copyRes.requiresModalFallback) {
      setCopyFallbackText(summary);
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
      setSvgBlockedWarning(null);
      setRateLimitCountdown(null);
      setCopiedWa(false);
      setCopyFallbackText(null);
      if (showConfirmation) {
        const msg =
          'Sudah dibersihkan — gambar, rincian angka, dan hasil cek dihapus dari perangkat kamu.';
        setMemoryWipedNotice(msg);
        showToast('Semua data di layar sudah dibersihkan.');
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

      {/* Social In-App Browser Guidance */}
      {inAppInfo.isInApp && !dismissInAppTip && (
        <div className="w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 pt-3">
          <div
            role="status"
            data-testid="inapp-browser-tip"
            className="rounded-xl border border-[#E5E7EB] bg-white px-3.5 py-2.5 flex items-start justify-between gap-2 text-[12px] text-[#111827]"
          >
            <div className="flex items-start gap-2">
              <ExternalLink className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />
              <span>{inAppInfo.tip}</span>
            </div>
            <button
              type="button"
              onClick={() => setDismissInAppTip(true)}
              aria-label="Tutup pemberitahuan peramban"
              className="p-1 text-[#6B7280] hover:text-[#111827] cursor-pointer"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Offline Banner */}
      {!isOnline && (
        <div className="w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 pt-3">
          <div
            role="status"
            className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2 flex items-center gap-2 text-[12px] font-medium text-[#D97706]"
          >
            <WifiOff className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Sedang offline — seluruh pemeriksaan bukti &amp; segel foto tetap berjalan.</span>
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
              {/* Zero-Storage Bar + Instant Memory Wipe */}
              <div className="rounded-2xl border border-[#A7F3D0] bg-[#ECFDF5]/80 px-3.5 sm:px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5">
                <button
                  type="button"
                  onClick={() => setIsPrivacyModalOpen(true)}
                  className="inline-flex items-center gap-2 text-[12px] font-semibold text-[#059669] hover:underline text-left cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    100% Aman • Dicek Langsung di Perangkat Kamu • Tidak Disimpan di Server
                  </span>
                </button>

                <button
                  type="button"
                  data-testid="wipe-memory-btn"
                  onClick={() => handleWipeAndReset(true)}
                  className="min-h-[36px] px-3 py-1.5 rounded-xl bg-white hover:bg-[#FEF2F2] border border-[#FECACA] text-[#DC2626] text-[12px] font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>Bersihkan Layar</span>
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
                          <span>Tersalin untuk WA</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span>Salin Hasil untuk Kirim ke WA</span>
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => handleWipeAndReset(false)}
                      className="min-h-[48px] px-4 py-2.5 rounded-xl bg-white hover:bg-gray-50 border border-[#E5E7EB] text-[#111827] text-[13px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <RotateCcw className="w-4 h-4 text-[#6B7280] shrink-0" aria-hidden="true" />
                      <span>Bersihkan &amp; Cek Bukti Lain</span>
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
              svgBlockedWarning={svgBlockedWarning}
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

      {/* Calm Huniin Attribution Footer */}
      <footer className="w-full border-t border-[#E5E7EB]/80 bg-white/70 py-4 px-4 sm:px-6 lg:px-8">
        <div className="max-w-6xl mx-auto text-center text-[11px] sm:text-[12px] text-[#6B7280] leading-relaxed">
          Inisiatif gratis dari{' '}
          <a
            href="https://huniin.com"
            target="_blank"
            rel="noopener noreferrer"
            className="font-semibold text-[#111827] hover:text-[#059669] underline decoration-[#E5E7EB] underline-offset-2"
          >
            Huniin
          </a>{' '}
          (<span className="font-mono-tabular">huniin.com</span>) untuk melindungi transaksi sewa
          hunian, kos, dan jual beli online dari penipuan bukti digital.
        </div>
      </footer>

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
                  <span>Tersalin</span>
                </>
              ) : (
                <>
                  <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>Salin ke WA</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => handleWipeAndReset(false)}
              className="min-h-[46px] px-3.5 py-2.5 rounded-xl bg-[#FAFAFA] hover:bg-gray-100 border border-[#E5E7EB] text-[#111827] text-[12px] sm:text-[13px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4 text-[#6B7280] shrink-0" aria-hidden="true" />
              <span>Cek Bukti Lain</span>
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

      {/* Selectable-Text Clipboard Fallback Modal for Strict In-App WebViews */}
      {copyFallbackText && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="copy-fallback-title"
          data-testid="copy-fallback-modal"
          onClick={(e) => {
            if (e.target === e.currentTarget) setCopyFallbackText(null);
          }}
        >
          <div className="w-full max-w-md rounded-2xl bg-white border border-[#E5E7EB] p-5 shadow-xl space-y-3">
            <h2 id="copy-fallback-title" className="text-[15px] font-bold text-[#111827]">
              Salin Ringkasan Secara Manual
            </h2>
            <p className="text-[12px] text-[#6B7280]">
              Peramban bawaan aplikasi chat membatasi tombol salin otomatis. Tekan tahan kotak di
              bawah lalu pilih <strong>Salin</strong>:
            </p>
            <textarea
              readOnly
              rows={8}
              value={copyFallbackText}
              onFocus={(e) => e.currentTarget.select()}
              className="w-full p-3 rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] text-[12px] font-mono-tabular text-[#111827]"
            />
            <button
              type="button"
              onClick={() => setCopyFallbackText(null)}
              className="w-full min-h-[44px] rounded-xl bg-[#111827] text-white text-[13px] font-semibold cursor-pointer"
            >
              Tutup
            </button>
          </div>
        </div>
      )}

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
