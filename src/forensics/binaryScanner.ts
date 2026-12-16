import { sanitizeUntrustedString } from '../security/sanitizer';
import type { MagicByteReport } from '../types/verification';

export interface BinaryProvenanceReport {
  magicByteInfo: MagicByteReport;
  trailingBytesAfterEoi: number | null;
  hasTrailingAnomaly: boolean;
  pngTextChunks: string[];
  jpegAppMarkers: string[];
  detectedAiTrace: string | null;
  detectedEditor: string | null;
  rawCameraHints: string[];
}

function bytesContainAscii(bytes: Uint8Array, needle: string): boolean {
  const limit = Math.min(bytes.length, 512 * 1024);
  const decoder = new TextDecoder('latin1');
  const headText = decoder.decode(bytes.subarray(0, limit));
  if (headText.includes(needle)) return true;
  if (bytes.length > limit) {
    const tailText = decoder.decode(bytes.subarray(Math.max(limit, bytes.length - 256 * 1024)));
    return tailText.includes(needle);
  }
  return false;
}

export function inspectMagicBytes(bytes: Uint8Array, fileName: string): MagicByteReport {
  const ext = (fileName.split('.').pop() ?? '').toLowerCase();
  const expectedMap: Record<string, string> = {
    jpg: 'JPEG',
    jpeg: 'JPEG',
    png: 'PNG',
    webp: 'WebP',
    pdf: 'PDF',
    docx: 'DOCX',
    apk: 'APK',
  };
  const expectedFormat = expectedMap[ext] ?? (ext ? ext.toUpperCase() : 'Tidak Diketahui');

  let detectedFormat: MagicByteReport['detectedFormat'] = 'Tidak Dikenal';

  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    detectedFormat = 'JPEG';
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    detectedFormat = 'PNG';
  } else if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    detectedFormat = 'WebP';
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46
  ) {
    detectedFormat = 'PDF';
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04
  ) {
    const looksLikeApk =
      bytesContainAscii(bytes, 'AndroidManifest.xml') || bytesContainAscii(bytes, 'classes.dex');
    const looksLikeDocx =
      bytesContainAscii(bytes, 'word/document.xml') || bytesContainAscii(bytes, '[Content_Types].xml');
    if (looksLikeApk) {
      detectedFormat = 'APK';
    } else if (looksLikeDocx) {
      detectedFormat = 'DOCX';
    } else {
      detectedFormat = ext === 'apk' ? 'APK' : 'DOCX';
    }
  }

  const extensionMatch =
    detectedFormat !== 'Tidak Dikenal' && detectedFormat === expectedFormat;

  let spoofWarning: string | undefined;
  if (detectedFormat === 'Tidak Dikenal') {
    spoofWarning = `Header biner tidak sesuai standar ${sanitizeUntrustedString(expectedFormat, 32)}. Berkas mungkin rusak atau disamarkan.`;
  } else if (!extensionMatch) {
    spoofWarning = `Ekstensi file (.${sanitizeUntrustedString(ext || '?', 16)}) tidak cocok dengan isi asli berkas (${detectedFormat}).`;
  }

  return {
    detectedFormat,
    expectedFormat,
    extensionMatch,
    spoofWarning,
  };
}

/**
 * Checks trailing bytes after the JPEG EOI marker (FF D9).
 * Significant non-zero trailing payloads indicate appended data or tampering.
 */
export function inspectJpegEoiTrailing(bytes: Uint8Array): {
  trailingBytes: number;
  hasTrailingAnomaly: boolean;
} {
  let lastEoiOffset = -1;
  for (let i = bytes.length - 2; i >= 2; i--) {
    if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) {
      lastEoiOffset = i;
      break;
    }
  }
  if (lastEoiOffset === -1) {
    return { trailingBytes: 0, hasTrailingAnomaly: false };
  }
  const tailStart = lastEoiOffset + 2;
  const trailingBytes = bytes.length - tailStart;
  if (trailingBytes <= 16) {
    return { trailingBytes, hasTrailingAnomaly: false };
  }
  let nonZero = 0;
  for (let i = tailStart; i < bytes.length; i++) {
    if (bytes[i] !== 0x00 && bytes[i] !== 0xff) {
      nonZero++;
    }
  }
  return {
    trailingBytes,
    hasTrailingAnomaly: nonZero > 32,
  };
}

/**
 * Parses structural PNG tEXt / iTXt / zTXt chunks from raw bytes.
 */
export function extractPngTextChunks(bytes: Uint8Array): string[] {
  if (
    bytes.length < 16 ||
    bytes[0] !== 0x89 ||
    bytes[1] !== 0x50 ||
    bytes[2] !== 0x4e ||
    bytes[3] !== 0x47
  ) {
    return [];
  }

  const decoder = new TextDecoder('latin1');
  const chunks: string[] = [];
  let offset = 8; // skip PNG signature

  while (offset + 12 <= bytes.length && chunks.length < 40) {
    const length =
      ((bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3]) >>>
      0;
    const type = decoder.decode(bytes.slice(offset + 4, offset + 8));
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;

    if (dataEnd + 4 > bytes.length) break;

    if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
      const sampleLen = Math.min(length, 8192);
      chunks.push(`${type}:${decoder.decode(bytes.slice(dataStart, dataStart + sampleLen))}`);
    }
    if (type === 'IEND') break;
    offset = dataEnd + 4; // skip CRC
  }
  return chunks;
}

/**
 * Parses JPEG APP1..APP13 markers (0xFFE1..0xFFED) up to SOS (0xFFDA).
 */
export function extractJpegAppMarkers(bytes: Uint8Array): string[] {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return [];
  }
  const decoder = new TextDecoder('latin1');
  const markers: string[] = [];
  let offset = 2;

  while (offset + 4 <= bytes.length && markers.length < 40) {
    if (bytes[offset] !== 0xff) {
      offset++;
      continue;
    }
    const marker = bytes[offset + 1];
    if (marker === 0xda || marker === 0xd9) break; // SOS or EOI
    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    const segLen = (bytes[offset + 2] << 8) | bytes[offset + 3];
    if (segLen < 2 || offset + 2 + segLen > bytes.length) break;

    if (marker >= 0xe1 && marker <= 0xed) {
      const appNum = marker - 0xe0;
      const bodyStart = offset + 4;
      const bodyLen = Math.min(segLen - 2, 16384);
      markers.push(`APP${appNum}:${decoder.decode(bytes.slice(bodyStart, bodyStart + bodyLen))}`);
    }
    offset += 2 + segLen;
  }
  return markers;
}

function decodeRawHeadTail(bytes: Uint8Array): string {
  const head = bytes.slice(0, Math.min(bytes.length, 384 * 1024));
  const tailStart = Math.max(head.length, bytes.length - 128 * 1024);
  const tail = bytes.slice(tailStart);
  const decoder = new TextDecoder('latin1');
  return `${decoder.decode(head)}\n${decoder.decode(tail)}`;
}

export function scanBinaryAndProvenance(
  bytes: Uint8Array,
  fileName: string,
): BinaryProvenanceReport {
  const magicByteInfo = inspectMagicBytes(bytes, fileName);
  const isJpeg = magicByteInfo.detectedFormat === 'JPEG';
  const isPng = magicByteInfo.detectedFormat === 'PNG';

  const eoi = isJpeg ? inspectJpegEoiTrailing(bytes) : { trailingBytes: null, hasTrailingAnomaly: false };
  const pngTextChunks = isPng ? extractPngTextChunks(bytes) : [];
  const jpegAppMarkers = isJpeg ? extractJpegAppMarkers(bytes) : [];

  const rawSlice = decodeRawHeadTail(bytes);
  const corpus = [rawSlice, ...pngTextChunks, ...jpegAppMarkers].join('\n');

  const aiPatterns: Array<[RegExp, string]> = [
    [/c2pa\.claim|c2pa|jumbf/i, 'C2PA / JUMBF Content Credentials'],
    [/trainedAlgorithmicMedia/i, 'trainedAlgorithmicMedia (AI)'],
    [/synthid/i, 'SynthID'],
    [/google generative ai/i, 'Google Generative AI'],
    [/adobe firefly|firefly/i, 'Adobe Firefly'],
    [/midjourney/i, 'Midjourney'],
    [/dall-?e/i, 'DALL-E'],
    [/stable diffusion|comfyui|automatic1111/i, 'Stable Diffusion'],
  ];

  let detectedAiTrace: string | null = null;
  for (const [pattern, label] of aiPatterns) {
    if (pattern.test(corpus)) {
      detectedAiTrace = label;
      break;
    }
  }

  const editorPatterns: Array<[RegExp, string]> = [
    [/adobe photoshop|photoshop/i, 'Adobe Photoshop'],
    [/canva/i, 'Canva'],
    [/picsart/i, 'PicsArt'],
    [/gimp/i, 'GIMP'],
    [/pixellab/i, 'PixelLab'],
    [/snapseed/i, 'Snapseed'],
    [/remini/i, 'Remini'],
    [/coreldraw|corel/i, 'CorelDRAW'],
    [/illustrator/i, 'Adobe Illustrator'],
    [/figma/i, 'Figma'],
    [/wps office|\bwps\b/i, 'WPS Office'],
  ];

  let detectedEditor: string | null = null;
  for (const [pattern, label] of editorPatterns) {
    if (pattern.test(corpus) || pattern.test(fileName)) {
      detectedEditor = label;
      break;
    }
  }

  const rawCameraHints: string[] = [];
  if (/Exif/i.test(corpus)) {
    if (/ExposureTime/i.test(corpus)) rawCameraHints.push('ExposureTime');
    if (/FNumber/i.test(corpus)) rawCameraHints.push('FNumber');
    if (/FocalLength/i.test(corpus)) rawCameraHints.push('FocalLength');
    if (/ISOSpeedRatings|PhotographicSensitivity/i.test(corpus)) {
      rawCameraHints.push('ISOSpeedRatings');
    }
    if (/LensModel/i.test(corpus)) rawCameraHints.push('LensModel');
  }

  return {
    magicByteInfo,
    trailingBytesAfterEoi: eoi.trailingBytes,
    hasTrailingAnomaly: eoi.hasTrailingAnomaly,
    pngTextChunks: pngTextChunks.map((c) => c.slice(0, 120)),
    jpegAppMarkers: jpegAppMarkers.map((m) => m.split(':')[0]),
    detectedAiTrace,
    detectedEditor,
    rawCameraHints,
  };
}
