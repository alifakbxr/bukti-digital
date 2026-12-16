import type { ExifReport } from '../types/verification';

export interface ChatCompressionInfo {
  isChatCompressed: boolean;
  chatApp: 'WhatsApp' | 'Telegram' | 'Aplikasi Chat' | null;
  confidence: 'high' | 'medium';
  notice: string;
  actionAdvice: string;
}

const WA_FILENAME_PATTERNS = [
  /IMG-\d{8}-WA\d+/i,
  /WhatsApp\s*Image\s*\d{4}-\d{2}-\d{2}/i,
  /\bWA\d{4,}\b/i,
  /WhatsApp/i,
];

const TELEGRAM_FILENAME_PATTERNS = [
  /photo_\d+@\d+-\d+-\d+/i,
  /\btelegram\b/i,
];

// WhatsApp standard downsampling constraints
const COMMON_CHAT_DIMENSIONS = new Set([1600, 1280, 1200, 1024, 800, 720]);

/**
 * Detects if an uploaded image has gone through messaging app lossy re-compression,
 * which strips raw EXIF/XMP blocks and downsamples the image.
 */
export function detectChatRecompression(
  fileName: string,
  imageDimensions?: { width: number; height: number },
  exifReport?: ExifReport,
  isJpegOrPng: boolean = true,
): ChatCompressionInfo {
  if (!isJpegOrPng) {
    return {
      isChatCompressed: false,
      chatApp: null,
      confidence: 'medium',
      notice: '',
      actionAdvice: '',
    };
  }

  const cleanName = fileName || '';
  const isWaName = WA_FILENAME_PATTERNS.some((p) => p.test(cleanName));
  const isTgName = TELEGRAM_FILENAME_PATTERNS.some((p) => p.test(cleanName));

  const hasNoExif =
    !exifReport ||
    (!exifReport.make &&
      !exifReport.model &&
      !exifReport.dateTimeOriginal &&
      !exifReport.software &&
      (!exifReport.cameraSignals || exifReport.cameraSignals.length === 0));

  const maxDim = imageDimensions
    ? Math.max(imageDimensions.width, imageDimensions.height)
    : 0;

  const isChatDimension =
    maxDim > 0 &&
    (COMMON_CHAT_DIMENSIONS.has(maxDim) || (maxDim <= 1600 && maxDim >= 600));

  let isChatCompressed = false;
  let chatApp: ChatCompressionInfo['chatApp'] = null;
  let confidence: 'high' | 'medium' = 'medium';

  if (isWaName) {
    isChatCompressed = true;
    chatApp = 'WhatsApp';
    confidence = 'high';
  } else if (isTgName) {
    isChatCompressed = true;
    chatApp = 'Telegram';
    confidence = 'high';
  } else if (hasNoExif && isChatDimension && maxDim <= 1600) {
    // Stripped EXIF + standard mobile chat downsample width
    isChatCompressed = true;
    chatApp = 'Aplikasi Chat';
    confidence = 'medium';
  }

  const appLabel = chatApp ?? 'aplikasi chat (seperti WhatsApp)';
  const notice = `Gambar ini tampak sudah dikompresi ulang oleh ${appLabel}, sehingga jejak edit lama bisa tertutup.`;
  const actionAdvice = `Minta pengirim mengirim bukti dalam format "Dokumen / HD" agar metadata asli dan kejernihan piksel dapat diperiksa secara maksimal.`;

  return {
    isChatCompressed,
    chatApp,
    confidence,
    notice,
    actionAdvice,
  };
}
