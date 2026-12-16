import jsQR from 'jsqr';
import {
  enforceImagePixelCeiling,
  STAGE_TIMEOUT_MS,
  withStageTimeout,
} from '../security/resourceGuard';
import { defangUrl, sanitizeUntrustedString } from '../security/sanitizer';
import type { QrisReport } from '../types/verification';

function parseTlvMap(payload: string): Record<string, string> {
  const tags: Record<string, string> = {};
  let idx = 0;
  while (idx + 4 <= payload.length) {
    const tag = payload.slice(idx, idx + 2);
    const lenStr = payload.slice(idx + 2, idx + 4);
    if (!/^\d{2}$/.test(tag) || !/^\d{2}$/.test(lenStr)) {
      break;
    }
    const len = parseInt(lenStr, 10);
    const valStart = idx + 4;
    const valEnd = valStart + len;
    if (valEnd > payload.length) {
      break;
    }
    tags[tag] = payload.slice(valStart, valEnd);
    idx = valEnd;
  }
  return tags;
}

/**
 * Computes standard ISO/IEC 13239 CRC-16 CCITT-FALSE (poly 0x1021, init 0xFFFF).
 */
export function crc16CcittFalse(input: string): string {
  let crc = 0xffff;
  for (let i = 0; i < input.length; i++) {
    crc ^= input.charCodeAt(i) << 8;
    for (let j = 0; j < 8; j++) {
      if (crc & 0x8000) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

function tlv(tag: string, value: string): string {
  return `${tag}${String(value.length).padStart(2, '0')}${value}`;
}

/**
 * Builds a standards-compliant EMVCo Indonesian QRIS payload with valid CRC-16 checksum (tag 63).
 */
export function buildSampleQrisPayload(
  merchantName: string,
  merchantCity: string,
  amount?: number,
): string {
  const merchantAcct =
    tlv('00', 'ID.CO.QRIS.WWW') +
    tlv('01', '936000080000123456') +
    tlv('02', 'ID1020012345678') +
    tlv('03', 'UMI');

  const body =
    tlv('00', '01') +
    tlv('01', amount ? '12' : '11') +
    tlv('26', merchantAcct) +
    tlv('52', '5812') +
    tlv('53', '360') +
    (amount ? tlv('54', String(Math.round(amount))) : '') +
    tlv('58', 'ID') +
    tlv('59', merchantName.slice(0, 25)) +
    tlv('60', merchantCity.slice(0, 15)) +
    tlv('61', '40115') +
    '6304';

  return `${body}${crc16CcittFalse(body)}`;
}

/**
 * Layer 6: Decodes EMVCo QRIS TLV tags and verifies the ISO/IEC 13239 CRC-16 CCITT checksum (tag 63).
 * Flags CRC mismatch as tampering and flags HTTP/HTTPS/shortener URLs as Quishing.
 */
export function verifyEmvCoQrisPayload(rawPayload: string): QrisReport {
  const trimmed = sanitizeUntrustedString(rawPayload, 1024);

  if (
    /^(?:https?|javascript|data|vbscript):/i.test(trimmed) ||
    /\.(apk|xyz|top|tk|ml|bit\.ly|tinyurl)/i.test(trimmed)
  ) {
    const isApkOrShortener = /\.(apk|xyz|top|tk|ml)|bit\.ly|tinyurl|t\.me|wa\.me/i.test(trimmed);
    return {
      rawPayload: defangUrl(trimmed),
      kind: 'url',
      isSuspiciousUrl: true,
      warning: isApkOrShortener
        ? 'QR Code mengarah ke tautan pendek / unduhan APK berbahaya (Quishing).'
        : 'QR Code bukan QRIS resmi, melainkan tautan situs web eksternal. Periksa domain sebelum membuka.',
    };
  }

  const isEmvPrefix = trimmed.startsWith('000201');
  const root = parseTlvMap(trimmed);
  const looksLikeEmvCo =
    isEmvPrefix ||
    (root['00'] === '01' && (Boolean(root['59']) || Boolean(root['58']) || Boolean(root['53'])));

  if (!looksLikeEmvCo) {
    return {
      rawPayload: trimmed,
      kind: 'text',
      isSuspiciousUrl: false,
    };
  }

  let acquirerDomain: string | undefined;
  for (let t = 26; t <= 51; t++) {
    const key = String(t).padStart(2, '0');
    if (root[key]) {
      const sub = parseTlvMap(root[key]);
      if (sub['00']) {
        acquirerDomain = sub['00'];
        break;
      }
    }
  }

  const rawAmount = root['54'] ? Number(root['54']) : undefined;
  const amount = typeof rawAmount === 'number' && Number.isFinite(rawAmount) ? rawAmount : undefined;

  // Verify ISO/IEC 13239 CRC-16 CCITT-FALSE (tag 63)
  let crcValid: boolean | undefined;
  let crcActual: string | undefined;
  let crcExpected: string | undefined;

  if (root['63'] && trimmed.length >= 8) {
    const tag63Pos = trimmed.lastIndexOf('6304');
    if (tag63Pos !== -1 && tag63Pos + 8 <= trimmed.length) {
      const dataForCrc = trimmed.slice(0, tag63Pos + 4);
      crcActual = trimmed.slice(tag63Pos + 4, tag63Pos + 8).toUpperCase();
      crcExpected = crc16CcittFalse(dataForCrc);
      crcValid = crcActual === crcExpected;
    } else {
      crcValid = false;
    }
  } else {
    crcValid = false;
  }

  return {
    rawPayload: trimmed,
    kind: 'qris',
    merchantName: root['59'] ? sanitizeUntrustedString(root['59'], 80) : undefined,
    merchantCity: root['60'] ? sanitizeUntrustedString(root['60'], 40) : undefined,
    countryCode: root['58'] ? sanitizeUntrustedString(root['58'], 8) : undefined,
    amount,
    acquirerDomain: acquirerDomain ? sanitizeUntrustedString(acquirerDomain, 64) : undefined,
    crcValid,
    crcActual,
    crcExpected,
    isSuspiciousUrl: false,
    warning:
      crcValid === false
        ? `Checksum CRC-16 QRIS tidak valid (${crcActual ?? '?'} ≠ ${crcExpected ?? '?'}). Payload QR telah diubah!`
        : undefined,
  };
}

/**
 * Scans an uploaded image URL for QR codes / Indonesian QRIS using jsQR on HTML5 Canvas.
 */
export async function analyzeQrFromImageUrl(imageUrl: string): Promise<QrisReport | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') {
    return null;
  }

  try {
    return await withStageTimeout(
      'QRIS Decoder',
      async (signal) => {
        const img = await new Promise<HTMLImageElement>((resolve, reject) => {
          const el = new Image();
          el.crossOrigin = 'anonymous';
          el.onload = () => resolve(el);
          el.onerror = () => reject(new Error('Gagal memuat gambar untuk pemindaian QR'));
          el.src = imageUrl;
        });
        if (signal.aborted) return null;

        const w = img.naturalWidth || img.width;
        const h = img.naturalHeight || img.height;
        const ceiling = enforceImagePixelCeiling(w, h, 1024, true);
        if (!ceiling.safe) return null;

        const cw = Math.max(32, ceiling.targetWidth);
        const ch = Math.max(32, ceiling.targetHeight);

        const canvas = document.createElement('canvas');
        canvas.width = cw;
        canvas.height = ch;
        const ctx = canvas.getContext('2d');
        if (!ctx) return null;

        ctx.drawImage(img, 0, 0, cw, ch);
        const imgData = ctx.getImageData(0, 0, cw, ch);
        ctx.clearRect(0, 0, cw, ch);
        canvas.width = 0;
        canvas.height = 0;

        const decoded = jsQR(imgData.data, cw, ch, { inversionAttempts: 'attemptBoth' });

        if (decoded?.data) {
          return verifyEmvCoQrisPayload(decoded.data);
        }

        return null;
      },
      STAGE_TIMEOUT_MS,
    );
  } catch {
    return null;
  }
}
