import React from 'react';
import { Check, Loader2 } from 'lucide-react';

interface ScanningStateProps {
  currentStep: number;
  fileName: string;
}

const STEPS = [
  {
    step: 1,
    title: 'Cek Biner & Metadata EXIF/XMP',
    detail: 'Memeriksa header biner, jejak aplikasi edit/AI, kamera fisik, & dokumen',
  },
  {
    step: 2,
    title: 'Dekode QRIS & OCR Nominal',
    detail: 'Membaca kode QRIS EMVCo serta nominal, biaya admin, dan total di struk',
  },
  {
    step: 3,
    title: 'Analisis Piksel ELA & Radar Penipuan',
    detail: 'Menghitung peta panas ELA dan memeriksa 10 pola penipuan Indonesia',
  },
];

export const ScanningState: React.FC<ScanningStateProps> = ({ currentStep, fileName }) => {
  return (
    <section
      aria-live="polite"
      aria-label="Sedang memeriksa bukti transfer"
      className="rounded-2xl border border-[#E5E7EB] bg-white p-5 space-y-5"
    >
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-xl bg-[#FAFAFA] border border-[#E5E7EB] flex items-center justify-center shrink-0">
          <Loader2 className="w-5 h-5 text-[#111827] animate-spin" aria-hidden="true" />
        </div>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#111827]">
            Memeriksa Secara Lokal di Perangkat...
          </h2>
          <p className="text-[12px] text-[#6B7280] truncate font-mono-tabular">{fileName}</p>
        </div>
      </div>

      <ol className="space-y-3">
        {STEPS.map((item) => {
          const isDone = currentStep > item.step;
          const isActive = currentStep === item.step;
          return (
            <li
              key={item.step}
              className={`rounded-xl border px-3.5 py-3 flex items-start gap-3 transition-colors ${
                isActive
                  ? 'border-[#111827]/25 bg-[#FAFAFA]'
                  : isDone
                    ? 'border-[#A7F3D0] bg-[#ECFDF5]/60'
                    : 'border-[#E5E7EB]/70 bg-white opacity-60'
              }`}
            >
              <div
                className={`w-6 h-6 rounded-full flex items-center justify-center text-[11px] font-bold shrink-0 mt-0.5 ${
                  isDone
                    ? 'bg-[#059669] text-white'
                    : isActive
                      ? 'bg-[#111827] text-white'
                      : 'bg-gray-200 text-[#6B7280]'
                }`}
              >
                {isDone ? <Check className="w-3.5 h-3.5" aria-hidden="true" /> : item.step}
              </div>
              <div className="min-w-0">
                <div className="text-[13px] font-semibold text-[#111827]">{item.title}</div>
                <div className="text-[12px] text-[#6B7280] leading-snug">{item.detail}</div>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
};
