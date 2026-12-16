import React from 'react';
import { Building2 } from 'lucide-react';
import { INDONESIAN_INSTITUTIONS, INSTITUTION_CATEGORIES } from '../constants/banks';
import type { ReceiptDetails } from '../types/verification';
import { formatRupiah, maskAccountNumber } from '../utils/forensicHelpers';

interface ReceiptBreakdownProps {
  receipt: ReceiptDetails;
  onOverrideBank?: (bankLabel: string) => void;
}

export const ReceiptBreakdown: React.FC<ReceiptBreakdownProps> = ({
  receipt,
  onOverrideBank,
}) => {
  const hasAmount = receipt.total > 0 || receipt.nominal > 0;
  const hasMismatch =
    typeof receipt.declaredTotal === 'number' && receipt.declaredTotal !== receipt.total;

  const isListed = INDONESIAN_INSTITUTIONS.some((inst) => inst.label === receipt.bank);

  return (
    <section
      aria-labelledby="receipt-breakdown-heading"
      className="rounded-2xl border border-[#E5E7EB] bg-white p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="receipt-breakdown-heading" className="text-[13px] font-bold text-[#111827]">
          Rincian Transaksi
        </h3>
        <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[#111827] bg-[#FAFAFA] border border-[#E5E7EB] rounded-lg px-2.5 py-1 max-w-full">
          <Building2 className="w-3.5 h-3.5 text-[#6B7280] shrink-0" aria-hidden="true" />
          <span className="truncate">{receipt.bank}</span>
        </span>
      </div>

      {/* Institution Selector / Override for cropped receipts */}
      {onOverrideBank && (
        <div className="rounded-xl border border-[#E5E7EB] bg-[#FAFAFA] p-2.5 space-y-1.5">
          <label
            htmlFor="institution-override-select"
            className="block text-[11px] font-semibold text-[#6B7280]"
          >
            Pilih / Koreksi Bank atau E-Wallet (jika header terpotong)
          </label>
          <select
            id="institution-override-select"
            value={receipt.bank}
            onChange={(e) => onOverrideBank(e.target.value)}
            className="w-full min-h-[40px] px-2.5 py-1.5 rounded-lg border border-[#E5E7EB] bg-white text-[12px] font-semibold text-[#111827] focus:outline-none focus:ring-2 focus:ring-[#111827]/20"
          >
            {!isListed && <option value={receipt.bank}>{receipt.bank} (Terdeteksi)</option>}
            {INSTITUTION_CATEGORIES.map((category) => (
              <optgroup key={category} label={category}>
                {INDONESIAN_INSTITUTIONS.filter((i) => i.category === category).map((inst) => (
                  <option key={inst.id} value={inst.label}>
                    {inst.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </div>
      )}

      <dl className="divide-y divide-[#E5E7EB] text-[13px]">
        <div className="py-2 flex items-center justify-between gap-4">
          <dt className="text-[#6B7280]">Nominal Utama</dt>
          <dd className="font-semibold text-[#111827] font-mono-tabular text-right">
            {hasAmount ? formatRupiah(receipt.nominal) : 'Cocokkan di struk'}
          </dd>
        </div>

        <div className="py-2 flex items-center justify-between gap-4">
          <dt className="text-[#6B7280]">Biaya Admin</dt>
          <dd className="font-medium text-[#111827] font-mono-tabular text-right">
            {hasAmount ? formatRupiah(receipt.adminFee) : '-'}
          </dd>
        </div>

        <div className="py-2 flex items-center justify-between gap-4">
          <dt className="font-semibold text-[#111827]">Total Tercantum</dt>
          <dd
            className={`font-bold font-mono-tabular text-right ${
              hasMismatch ? 'text-[#DC2626]' : 'text-[#111827]'
            }`}
          >
            {hasAmount ? formatRupiah(receipt.total) : 'Lihat dokumen'}
            {hasMismatch && typeof receipt.declaredTotal === 'number' && (
              <span className="block text-[11px] font-medium text-[#DC2626]">
                Rincian terbaca: {formatRupiah(receipt.declaredTotal)}
              </span>
            )}
          </dd>
        </div>

        <div className="py-2 flex items-center justify-between gap-4">
          <dt className="text-[#6B7280]">Waktu Transaksi</dt>
          <dd className="font-medium text-[#111827] font-mono-tabular text-right">
            {receipt.timestampWib}
          </dd>
        </div>

        <div className="py-2 flex items-center justify-between gap-4">
          <dt className="text-[#6B7280]">ID Referensi</dt>
          <dd className="font-medium text-[#111827] font-mono-tabular text-right truncate">
            {receipt.referenceId}
          </dd>
        </div>

        <div className="pt-2 flex items-center justify-between gap-4">
          <dt className="text-[#6B7280]">Rekening Tujuan</dt>
          <dd className="font-semibold text-[#111827] font-mono-tabular text-right">
            {maskAccountNumber(receipt.maskedAccount)}
          </dd>
        </div>
      </dl>
    </section>
  );
};
