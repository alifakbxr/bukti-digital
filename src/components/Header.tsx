import React from 'react';
import { Download, Lock, ShieldCheck } from 'lucide-react';

export type ActiveTab = 'cek' | 'segel';

interface HeaderProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  onOpenPrivacyModal: () => void;
  canInstallPwa: boolean;
  isIosPwa: boolean;
  onInstallPwa: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  onTabChange,
  onOpenPrivacyModal,
  canInstallPwa,
  isIosPwa,
  onInstallPwa,
}) => {
  return (
    <header className="w-full bg-white border-b border-[#E5E7EB]">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-3 sm:py-3.5">
        <div className="flex items-center justify-between gap-2 sm:gap-3">
          {/* Brand */}
          <div className="flex items-center gap-2.5 min-w-0 flex-1 md:flex-initial">
            <div
              className="w-9 h-9 rounded-xl bg-[#111827] text-white flex items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <ShieldCheck className="w-5 h-5 text-emerald-400" strokeWidth={2.2} />
            </div>
            <div className="min-w-0">
              <h1 className="text-[15px] sm:text-[16px] font-bold tracking-tight text-[#111827] leading-tight truncate flex items-center gap-1.5">
                <span>Bukti Digital</span>
                <a
                  href="https://huniin.com"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-[11px] font-medium text-emerald-700 bg-emerald-50 hover:bg-emerald-100 px-1.5 py-0.5 rounded transition-colors"
                >
                  by Huniin
                </a>
              </h1>
              <p className="text-[11px] sm:text-[12px] text-[#6B7280] leading-tight truncate">
                Cek Keaslian Bukti &amp; Segel Digital
              </p>
            </div>
          </div>

          {/* Desktop/Tablet Center Tabs */}
          <div
            role="tablist"
            aria-label="Menu utama Bukti Digital"
            className="hidden md:grid grid-cols-2 gap-1 p-1 rounded-xl bg-gray-100 border border-[#E5E7EB]/60 min-w-[260px]"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'cek'}
              onClick={() => onTabChange('cek')}
              className={`min-h-[38px] px-4 py-1.5 rounded-lg text-[13px] font-semibold transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'cek'
                  ? 'bg-white text-[#111827] shadow-xs border border-[#E5E7EB]/80'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              Cek Bukti
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'segel'}
              onClick={() => onTabChange('segel')}
              className={`min-h-[38px] px-4 py-1.5 rounded-lg text-[13px] font-semibold transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'segel'
                  ? 'bg-white text-[#111827] shadow-xs border border-[#E5E7EB]/80'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              Segel Bukti
            </button>
          </div>

          {/* Right Actions */}
          <div className="flex items-center gap-2 shrink-0">
            {(canInstallPwa || isIosPwa) && (
              <button
                type="button"
                onClick={onInstallPwa}
                aria-label="Pasang aplikasi ke layar utama"
                className="min-h-[38px] px-2.5 py-1.5 rounded-lg border border-[#E5E7EB] bg-white hover:bg-gray-50 text-[12px] font-semibold text-[#111827] inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                <span>Pasang</span>
              </button>
            )}

            <button
              type="button"
              data-testid="header-free-badge"
              onClick={onOpenPrivacyModal}
              aria-label="100% Gratis, Tanpa Batas, Privasi End-to-End — Buka Audit Zero-Storage"
              className="min-h-[38px] px-2.5 sm:px-3 py-1.5 rounded-full border border-[#A7F3D0] bg-[#ECFDF5] hover:bg-emerald-100/70 text-[11px] sm:text-[12px] font-semibold text-[#059669] inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Lock className="w-3 h-3 shrink-0" aria-hidden="true" />
              <span className="hidden sm:inline">100% Gratis • Tanpa Batas • Privasi E2E</span>
              <span className="sm:hidden">100% Gratis • E2E</span>
            </button>
          </div>
        </div>

        {/* Mobile/Small-Tablet Secondary Row */}
        <div className="mt-2.5 md:hidden">
          <div
            role="tablist"
            aria-label="Menu utama Bukti Digital"
            className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-gray-100 border border-[#E5E7EB]/60"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'cek'}
              onClick={() => onTabChange('cek')}
              className={`min-h-[42px] px-3 py-1.5 rounded-lg text-[13px] font-semibold transition-all whitespace-nowrap cursor-pointer ${
                activeTab === 'cek'
                  ? 'bg-white text-[#111827] shadow-xs border border-[#E5E7EB]/80'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              Cek Bukti
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'segel'}
              onClick={() => onTabChange('segel')}
              className={`min-h-[42px] px-3 py-1.5 rounded-lg text-[13px] font-semibold transition-all whitespace-nowrap cursor-pointer ${
                activeTab === 'segel'
                  ? 'bg-white text-[#111827] shadow-xs border border-[#E5E7EB]/80'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              Segel Bukti
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};
