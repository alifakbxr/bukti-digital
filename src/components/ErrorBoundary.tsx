import React, { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RefreshCw, ShieldCheck } from 'lucide-react';
import { rateLimiter } from '../security/rateLimiter';
import { revokeAllTrackedObjectUrls } from '../utils/memoryGuard';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  public override state: State = {
    hasError: false,
    error: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  public override componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    console.error('Unhandled app error in Bukti Digital:', error, errorInfo);
    // Explicitly purge any active RAM buffers and tracked blob URLs on crash
    try {
      rateLimiter.clearAllMemory();
      revokeAllTrackedObjectUrls();
    } catch {
      // Ignore recovery errors
    }
  }

  private handleReset = (): void => {
    try {
      rateLimiter.clearAllMemory();
      revokeAllTrackedObjectUrls();
    } catch {
      // ignore
    }
    this.setState({ hasError: false, error: null });
    // Reload if needed to restart workers cleanly
    if (typeof window !== 'undefined') {
      window.location.reload();
    }
  };

  public override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#FAFAFA] flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-2xl border border-[#E5E7EB] bg-white p-6 sm:p-8 shadow-xs text-center">
            <div className="w-12 h-12 rounded-2xl bg-amber-50 border border-amber-200 flex items-center justify-center mx-auto mb-4 text-[#D97706]">
              <AlertTriangle className="w-6 h-6" aria-hidden="true" />
            </div>

            <h1 className="text-[18px] sm:text-[20px] font-bold text-[#111827]">
              Terjadi Kendala Memori / Peramban
            </h1>
            <p className="mt-2 text-[13px] text-[#6B7280] leading-relaxed">
              Berkas yang diproses mungkin melebihi kapasitas memori perangkat, atau peramban kehabisan sumber daya.
            </p>

            <div className="mt-4 p-3 rounded-xl bg-[#FAFAFA] border border-[#E5E7EB] text-left text-[12px] text-[#6B7280] flex items-start gap-2.5">
              <ShieldCheck className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" aria-hidden="true" />
              <span>
                <strong>Jaminan Privasi:</strong> Seluruh berkas Anda tetap berada di RAM lokal dan tidak pernah tersimpan di server.
              </span>
            </div>

            <button
              type="button"
              onClick={this.handleReset}
              className="mt-6 w-full min-h-[46px] rounded-xl bg-[#111827] hover:bg-gray-800 active:scale-[0.99] text-white text-[13px] font-semibold inline-flex items-center justify-center gap-2 transition-all cursor-pointer shadow-xs"
            >
              <RefreshCw className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Reset Aplikasi &amp; Bersihkan Memori</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
