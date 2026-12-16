import {
  MAX_STANDARD_FILE_BYTES,
  validateFileResourceLimits,
} from '../security/resourceGuard';
import { sanitizeUntrustedString } from '../security/sanitizer';
import type { CheckSignal, VerificationResult } from '../types/verification';

export const MAX_FILE_SIZE_BYTES = MAX_STANDARD_FILE_BYTES;

/**
 * Masks any 9-20 digit account/phone-like sequence while preserving the first 4 and last 2 digits.
 * Example: "5420123491" -> "5420••••91"
 */
export function maskAccountNumber(input: string): string {
  if (!input) return '••••';
  return input.replace(/\b(\d{4})(\d{3,14})(\d{2})\b/g, (_match, head: string, _mid: string, tail: string) => {
    return `${head}••••${tail}`;
  });
}

export function formatRupiah(amount: number): string {
  const safe = Number.isFinite(amount) ? Math.round(amount) : 0;
  return `Rp ${safe.toLocaleString('id-ID')}`;
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatWibTimestamp(date: Date = new Date()): string {
  const formatter = new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  return `${formatter.format(date).replace('.', ':')} WIB`;
}

export function getJakartaDateKey(date: Date = new Date()): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Jakarta',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(date);
}

export function validateUploadFile(file: {
  name: string;
  type: string;
  size: number;
}): { valid: boolean; error?: string; isPdf: boolean; isDocx: boolean; isApk: boolean } {
  const res = validateFileResourceLimits(file);
  return {
    valid: res.valid,
    ...(res.error ? { error: res.error } : {}),
    isPdf: res.isPdf,
    isDocx: res.isDocx,
    isApk: res.isApk,
  };
}

export interface ByteInspectionReport {
  detectedEditor: string | null;
  detectedAiTrace: string | null;
  detectedCameraDevice: string | null;
  signals: CheckSignal[];
}

/**
 * Inspects raw file bytes (EXIF/XMP/iTXt/PDF Producer) for real editor/AI/camera metadata traces
 * without sending files to external servers in local/demo mode.
 */
export function inspectImageBytesAndMetadata(
  bytes: Uint8Array,
  fileName: string,
): ByteInspectionReport {
  // Scan up to first 256 KB + last 64 KB for metadata strings
  const headSlice = bytes.slice(0, Math.min(bytes.length, 256 * 1024));
  const tailStart = Math.max(headSlice.length, bytes.length - 64 * 1024);
  const tailSlice = bytes.slice(tailStart);

  const decoder = new TextDecoder('latin1');
  const text = `${decoder.decode(headSlice)}\n${decoder.decode(tailSlice)}`;
  const lowerText = text.toLowerCase();
  const lowerName = fileName.toLowerCase();

  let detectedEditor: string | null = null;
  const editorSignatures: Array<[RegExp, string]> = [
    [/canva/i, 'Canva'],
    [/adobe photoshop/i, 'Adobe Photoshop'],
    [/photoshop/i, 'Adobe Photoshop'],
    [/picsart/i, 'PicsArt'],
    [/pixellab/i, 'PixelLab'],
    [/snapseed/i, 'Snapseed'],
    [/gimp/i, 'GIMP'],
    [/figma/i, 'Figma'],
    [/coreldraw/i, 'CorelDRAW'],
    [/illustrator/i, 'Adobe Illustrator'],
  ];

  for (const [pattern, label] of editorSignatures) {
    if (pattern.test(text) || pattern.test(lowerName)) {
      detectedEditor = label;
      break;
    }
  }

  let detectedAiTrace: string | null = null;
  const aiSignatures: Array<[RegExp, string]> = [
    [/c2pa|jumbf|contentcredentials/i, 'Jejak C2PA / Generator AI'],
    [/synthid/i, 'Watermark SynthID'],
    [/midjourney|dall-e|stable diffusion|comfyui|automatic1111/i, 'Generator Gambar AI'],
  ];
  for (const [pattern, label] of aiSignatures) {
    if (pattern.test(text)) {
      detectedAiTrace = label;
      break;
    }
  }

  let detectedCameraDevice: string | null = null;
  const hasExifHeader = text.includes('Exif') && (lowerText.includes('fnumber') || lowerText.includes('exposuretime') || lowerText.includes('iso') || /apple|samsung|xiaomi|oppo|vivo|realme|iphone|sm-[a-z0-9]+/i.test(text));
  if (hasExifHeader) {
    if (/iphone|apple/i.test(text)) detectedCameraDevice = 'Kamera iPhone';
    else if (/samsung|sm-/i.test(text)) detectedCameraDevice = 'Kamera Samsung';
    else if (/xiaomi|redmi|poco/i.test(text)) detectedCameraDevice = 'Kamera Xiaomi';
    else detectedCameraDevice = 'Kamera Ponsel';
  } else if (/recapture|foto_layar|camera|img_\d{4}/i.test(lowerName)) {
    detectedCameraDevice = 'Foto Kamera';
  }

  const captureSignal: CheckSignal = detectedCameraDevice
    ? {
        id: 'capture_source',
        label: 'Sumber Tangkapan',
        status: 'warning',
        valueLabel: 'Kemungkinan Foto Layar',
        explanation: `Terdeteksi jejak ${detectedCameraDevice} (EXIF foto kamera). Pastikan cek mutasi rekening langsung.`,
      }
    : {
        id: 'capture_source',
        label: 'Sumber Tangkapan',
        status: 'clean',
        valueLabel: 'Screenshot / File Digital Langsung',
        explanation: 'Tidak ditemukan jejak lensa kamera fisik pada metadata berkas.',
      };

  const editorSignal: CheckSignal =
    detectedEditor || detectedAiTrace
      ? {
          id: 'editor_trace',
          label: 'Jejak Aplikasi Edit / AI',
          status: 'danger',
          valueLabel: `Terdeteksi ${detectedAiTrace ?? detectedEditor}`,
          explanation: `Metadata berkas memuat tanda pengolah gambar (${detectedAiTrace ?? detectedEditor}). Periksa ulang angka nominal.`,
        }
      : {
          id: 'editor_trace',
          label: 'Jejak Aplikasi Edit / AI',
          status: 'clean',
          valueLabel: 'Bersih dari Jejak Editor',
          explanation: 'Tidak ada tanda aplikasi pengedit gambar (Canva, Photoshop, atau generator AI) di metadata file.',
        };

  const arithmeticSignal: CheckSignal = {
    id: 'arithmetic',
    label: 'Konsistensi Hitungan',
    status: detectedEditor || detectedAiTrace ? 'warning' : 'clean',
    valueLabel:
      detectedEditor || detectedAiTrace
        ? 'Perlu Pencocokan Manual'
        : 'Format Struk Wajar',
    explanation:
      detectedEditor || detectedAiTrace
        ? 'Karena ada jejak editor, pastikan nominal utama dan total di mutasi bank Anda benar-benar sama.'
        : 'Dalam mode lokal, silakan cocokkan nominal pada gambar dengan rincian mutasi rekening Anda.',
  };

  return {
    detectedEditor,
    detectedAiTrace,
    detectedCameraDevice,
    signals: [captureSignal, editorSignal, arithmeticSignal],
  };
}

export function buildWhatsAppSummary(result: VerificationResult): string {
  const statusLabel =
    result.verdict === 'AMAN'
      ? 'TERLIHAT ASLI (Aman)'
      : result.verdict === 'PERLU_CEK_MUTASI'
        ? 'FOTO DARI LAYAR HP LAIN (Wajib Cek Mutasi)'
        : 'TERDETEKSI EDITAN / BERBAHAYA';

  const maskedAcct = maskAccountNumber(sanitizeUntrustedString(result.receipt.maskedAccount, 64));
  const lines = [
    `*Hasil Pengecekan Bukti Digital*`,
    `Status: ${statusLabel}`,
    `Bank / E-Wallet: ${sanitizeUntrustedString(result.receipt.bank, 80)}`,
    `Nominal: ${formatRupiah(result.receipt.total)}`,
    `No. Rekening: ${maskedAcct}`,
    `No. Referensi: ${sanitizeUntrustedString(result.receipt.referenceId, 64)}`,
    `Waktu Struk: ${sanitizeUntrustedString(result.receipt.timestampWib, 64)}`,
  ];
  if (result.qrisReport?.kind === 'qris' && result.qrisReport.merchantName) {
    lines.push(
      `Merchant QRIS: ${sanitizeUntrustedString(result.qrisReport.merchantName, 80)}${result.qrisReport.merchantCity ? ` (${sanitizeUntrustedString(result.qrisReport.merchantCity, 40)})` : ''}`,
    );
  }
  lines.push(
    `Kode Berkas: SHA256-${result.sha256Short}`,
    ``,
    `Catatan: ${sanitizeUntrustedString(result.summary, 320)}`,
    ``,
    `Dicek gratis via cekbuktidigital.huniin.com (by Huniin)`,
  );
  return lines.join('\n');
}

export async function copyTextReliably(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to execCommand fallback
  }

  try {
    if (typeof document === 'undefined') return false;
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    textarea.style.left = '-9999px';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}
