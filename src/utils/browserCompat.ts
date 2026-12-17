/**
 * Browser Compatibility, In-App WebView Detection & Fallback Utilities
 * Provides resilient fallbacks for WhatsApp, Instagram, Threads, and mobile WebViews
 * where standard navigator.clipboard or <a download> may be restricted.
 */

export interface InAppBrowserInfo {
  isInApp: boolean;
  appName: 'WhatsApp' | 'Instagram' | 'Threads' | 'Facebook' | 'Line' | 'Twitter/X' | 'In-App Browser' | null;
  tip: string;
}

export interface CopyResult {
  success: boolean;
  requiresModalFallback: boolean;
}

/**
 * Detects whether the user is running inside a social in-app browser / webview.
 */
export function detectInAppBrowser(): InAppBrowserInfo {
  if (typeof navigator === 'undefined') {
    return { isInApp: false, appName: null, tip: '' };
  }

  const ua = navigator.userAgent || '';
  let appName: InAppBrowserInfo['appName'] = null;

  if (/WhatsApp/i.test(ua)) {
    appName = 'WhatsApp';
  } else if (/Instagram/i.test(ua)) {
    appName = 'Instagram';
  } else if (/Threads/i.test(ua)) {
    appName = 'Threads';
  } else if (/FBAN|FBAV/i.test(ua)) {
    appName = 'Facebook';
  } else if (/Line\//i.test(ua)) {
    appName = 'Line';
  } else if (/Twitter/i.test(ua)) {
    appName = 'Twitter/X';
  } else if (/wv|WebView/i.test(ua) && !/Chrome\/[.0-9]+ Mobile/i.test(ua)) {
    appName = 'In-App Browser';
  }

  const isInApp = appName !== null;
  const tip = isInApp
    ? `Kamu membuka Bukti Digital di peramban bawaan ${appName}. Untuk pengalaman penuh (unduh segel & instalasi PWA), buka tautan di Chrome atau Safari.`
    : '';

  return { isInApp, appName, tip };
}

/**
 * Bulletproof clipboard copy:
 * 1. Attempts modern navigator.clipboard.writeText
 * 2. Falls back to execCommand('copy') via a temporary hidden textarea
 * 3. Returns requiresModalFallback: true if the host browser blocked both methods
 */
export async function copyTextBulletproof(text: string): Promise<CopyResult> {
  if (!text) {
    return { success: false, requiresModalFallback: false };
  }

  // 1. Try modern clipboard API
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return { success: true, requiresModalFallback: false };
    } catch {
      // Permission denied or WebView blocked; proceed to fallback
    }
  }

  // 2. Fallback to execCommand
  try {
    if (typeof document !== 'undefined') {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.top = '-9999px';
      textarea.style.left = '-9999px';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);

      textarea.focus();
      textarea.select();
      textarea.setSelectionRange(0, textarea.value.length);

      const ok = document.execCommand('copy');
      document.body.removeChild(textarea);

      if (ok) {
        return { success: true, requiresModalFallback: false };
      }
    }
  } catch {
    // Both failed
  }

  // 3. User interaction modal fallback required
  return { success: false, requiresModalFallback: true };
}

/**
 * Safe image download with press-and-hold fallback for WebViews.
 */
export function triggerDownloadOrProvideFallback(
  canvas: HTMLCanvasElement,
  filename: string,
): { downloadTriggered: boolean; dataUrl: string; requiresPressAndHold: boolean } {
  const dataUrl = canvas.toDataURL('image/png');
  const { isInApp } = detectInAppBrowser();

  // If inside an in-app browser like Instagram or Threads, programmatic <a> downloads often silently fail
  if (isInApp) {
    return {
      downloadTriggered: false,
      dataUrl,
      requiresPressAndHold: true,
    };
  }

  try {
    const link = document.createElement('a');
    link.href = dataUrl;
    link.download = filename || 'segel-bukti-digital.png';
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);

    return {
      downloadTriggered: true,
      dataUrl,
      requiresPressAndHold: false,
    };
  } catch {
    return {
      downloadTriggered: false,
      dataUrl,
      requiresPressAndHold: true,
    };
  }
}

/**
 * Safe data-URL download with press-and-hold fallback for social in-app browsers.
 */
export function triggerDataUrlDownloadOrFallback(
  dataUrl: string,
  filename: string,
): { downloadTriggered: boolean; dataUrl: string; requiresPressAndHold: boolean } {
  const { isInApp } = detectInAppBrowser();
  if (isInApp) {
    return {
      downloadTriggered: false,
      dataUrl,
      requiresPressAndHold: true,
    };
  }

  try {
    const link = document.createElement('a');
    link.href = dataUrl;
    link.download = filename || 'segel-bukti-digital.png';
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    return {
      downloadTriggered: true,
      dataUrl,
      requiresPressAndHold: false,
    };
  } catch {
    return {
      downloadTriggered: false,
      dataUrl,
      requiresPressAndHold: true,
    };
  }
}
