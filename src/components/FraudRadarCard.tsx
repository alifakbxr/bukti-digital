import React, { useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { FraudAlert } from '../types/verification';

interface FraudRadarCardProps {
  alerts: FraudAlert[];
}

export const FraudRadarCard: React.FC<FraudRadarCardProps> = ({ alerts }) => {
  const [showAllPatterns, setShowAllPatterns] = useState(false);

  const triggeredWarnings = alerts.filter(
    (a) => a.triggered && (a.severity === 'danger' || a.severity === 'warning'),
  );
  const overpaymentAdvisory = alerts.find(
    (a) => a.id === 'overpayment_scam' && a.severity === 'info',
  );
  const otherClearPatterns = alerts.filter(
    (a) => !a.triggered && a.id !== 'overpayment_scam',
  );

  return (
    <section
      aria-labelledby="fraud-radar-heading"
      data-testid="fraud-radar-card"
      className="rounded-2xl border border-[#E5E7EB] bg-white p-4 space-y-3"
    >
      <div className="flex items-center justify-between gap-2">
        <div>
          <h3 id="fraud-radar-heading" className="text-[13px] font-bold text-[#111827]">
            Radar 10 Modus Penipuan Indonesia
          </h3>
          <p className="text-[11px] text-[#6B7280]">
            Pemindaian otomatis transaksi WA, QRIS, PDF/DOCX, &amp; resi COD
          </p>
        </div>
        <span
          className={`text-[11px] font-semibold font-mono-tabular whitespace-nowrap ${
            triggeredWarnings.length > 0 ? 'text-[#DC2626]' : 'text-[#059669]'
          }`}
        >
          {triggeredWarnings.length > 0
            ? `${triggeredWarnings.length} indikasi aktif`
            : '0 indikasi bahaya'}
        </span>
      </div>

      {/* Triggered Risk Alerts */}
      {triggeredWarnings.length > 0 && (
        <ul className="space-y-2">
          {triggeredWarnings.map((alert) => {
            const isDanger = alert.severity === 'danger';
            return (
              <li
                key={alert.id}
                className={`rounded-xl border p-3 space-y-1 ${
                  isDanger
                    ? 'border-[#FECACA] bg-[#FEF2F2]/80'
                    : 'border-[#FDE68A] bg-[#FFFBEB]/80'
                }`}
              >
                <div className="flex items-start gap-2">
                  {isDanger ? (
                    <ShieldAlert
                      className="w-4 h-4 text-[#DC2626] shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                  ) : (
                    <AlertTriangle
                      className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                  )}
                  <div className="min-w-0 flex-1">
                    <div
                      className={`text-[12px] font-bold ${
                        isDanger ? 'text-[#DC2626]' : 'text-[#D97706]'
                      }`}
                    >
                      {alert.title}
                    </div>
                    <p className="mt-0.5 text-[12px] text-[#111827] leading-snug">
                      {alert.summary}
                    </p>
                    <p className="mt-1 text-[11px] text-[#6B7280] leading-snug">
                      <strong className="font-semibold text-[#111827]">Saran:</strong>{' '}
                      {alert.actionTip}
                    </p>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {/* Always-relevant Overpayment Seller Safeguard */}
      {overpaymentAdvisory && (
        <div className="rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] p-3 flex items-start gap-2">
          <Info className="w-4 h-4 text-[#6B7280] shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0 flex-1">
            <div className="text-[12px] font-semibold text-[#111827]">
              {overpaymentAdvisory.title}
            </div>
            <p className="mt-0.5 text-[11px] text-[#6B7280] leading-snug">
              {overpaymentAdvisory.actionTip}
            </p>
          </div>
        </div>
      )}

      {/* Toggle to inspect all 10 patterns including clear ones */}
      {otherClearPatterns.length > 0 && (
        <div>
          <button
            type="button"
            onClick={() => setShowAllPatterns((v) => !v)}
            aria-expanded={showAllPatterns}
            className="w-full min-h-[38px] px-3 py-1.5 rounded-xl border border-[#E5E7EB] bg-white hover:bg-gray-50 text-[12px] font-semibold text-[#111827] inline-flex items-center justify-between transition-colors cursor-pointer"
          >
            <span>
              {showAllPatterns
                ? 'Sembunyikan pola yang bersih'
                : `Lihat ${otherClearPatterns.length} pola lain yang bersih`}
            </span>
            {showAllPatterns ? (
              <ChevronUp className="w-4 h-4 text-[#6B7280]" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-4 h-4 text-[#6B7280]" aria-hidden="true" />
            )}
          </button>

          {showAllPatterns && (
            <ul className="mt-2 divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] px-3">
              {otherClearPatterns.map((pattern) => (
                <li key={pattern.id} className="py-2 flex items-start gap-2">
                  <ShieldCheck
                    className="w-3.5 h-3.5 text-[#059669] shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <div className="text-[12px] font-semibold text-[#111827]">{pattern.title}</div>
                    <p className="text-[11px] text-[#6B7280] leading-snug">{pattern.summary}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
};
