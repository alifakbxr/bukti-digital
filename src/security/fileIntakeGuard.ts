import { sanitizeUntrustedString } from './sanitizer';

/**
 * Strict File-Intake & Input Hardening Layer
 * - Blocks .svg / .svgz and sniffs disguised SVG/XML vectors in renamed files
 * - Detects Camouflaged APK Malware (e.g. invoice.pdf or struk.jpg containing AndroidManifest.xml / classes.dex)
 * - Detects Polyglot & Trailing Payload Smuggling (>64 KB after EOF marker)
 * - Sanitizes Filename against Unicode RTLO (U+202E), zero-width characters, and path traversal
 */

export interface FileNameSanitizeResult {
  cleanName: string;
  hasRtloSpoofing: boolean;
  hasPathTraversal: boolean;
  hasControlChars: boolean;
  warning?: string;
}

export interface SvgDetectionResult {
  isSvgOrXml: boolean;
  title?: string;
  body?: string;
}

export interface CamouflagedApkResult {
  isCamouflagedApk: boolean;
  declaredExtension: string;
  headline?: string;
  summary?: string;
}

export interface PolyglotInspectionResult {
  hasPolyglotSmuggling: boolean;
  trailingBytes: number;
  warning?: string;
}

export interface IntakeSafetyReport {
  fileNameInfo: FileNameSanitizeResult;
  svgInfo: SvgDetectionResult;
  camouflagedApk: CamouflagedApkResult;
  polyglotInfo: PolyglotInspectionResult;
  isSafeToParse: boolean;
  immediateError?: string;
}

// Unicode Bidirectional Override and Control Characters
const RTLO_AND_BIDI_CHARS = /[\u202A-\u202E\u2066-\u2069\u200B-\u200D\uFEFF\u00AD\u200E\u200F]/;
const RTLO_AND_BIDI_STRIP = /[\u202A-\u202E\u2066-\u2069\u200B-\u200D\uFEFF\u00AD\u200E\u200F]/g;
const PATH_TRAVERSAL_RE = /(?:\.\.[/\\]|[/\\])/;
const CONTROL_OR_NULL_RE = /[\x00-\x1F\x7F-\x9F]/;

/**
 * Strips dangerous characters from filenames and flags Unicode RTLO / zero-width spoofing attempts.
 */
export function sanitizeFileNameWithSpoofCheck(rawName: string): FileNameSanitizeResult {
  if (!rawName) {
    return {
      cleanName: 'berkas_bukti',
      hasRtloSpoofing: false,
      hasPathTraversal: false,
      hasControlChars: false,
    };
  }

  const hasRtloSpoofing = RTLO_AND_BIDI_CHARS.test(rawName);
  const hasPathTraversal = PATH_TRAVERSAL_RE.test(rawName);
  const hasControlChars = CONTROL_OR_NULL_RE.test(rawName);

  // Normalize: extract base filename only (strip directory components)
  const baseOnly = rawName.split(/[/\\]/).pop() ?? rawName;

  // Strip RTLO, bidi overrides, zero-width spaces, null bytes, and control characters
  let cleanName = baseOnly
    .replace(RTLO_AND_BIDI_STRIP, '')
    .replace(/[\x00-\x1F\x7F-\x9F]/g, '')
    .trim();

  cleanName = sanitizeUntrustedString(cleanName, 120) || 'berkas_bukti';

  let warning: string | undefined;
  if (hasRtloSpoofing) {
    warning =
      'Terdeteksi manipulasi nama berkas (Unicode RTLO / Karakter Tersembunyi). Berkas ini mungkin mencoba menyamarkan ekstensi berbahaya.';
  } else if (hasPathTraversal) {
    warning = 'Nama berkas mengandung karakter path traversal (direktori) yang telah dinetralisir.';
  }

  return {
    cleanName,
    hasRtloSpoofing,
    hasPathTraversal,
    hasControlChars,
    warning,
  };
}

/**
 * Detects SVG or XML vector formats by extension, MIME, or raw byte header sniffing.
 */
export function detectSvgOrXmlVector(
  bytes: Uint8Array,
  rawName: string = '',
  mimeType: string = '',
): SvgDetectionResult {
  const ext = (rawName.split('.').pop() ?? '').toLowerCase();
  const lowerMime = (mimeType || '').toLowerCase();

  const isExplicitSvgExt = ext === 'svg' || ext === 'svgz';
  const isExplicitSvgMime =
    lowerMime === 'image/svg+xml' || lowerMime === 'text/xml' || lowerMime === 'application/xml';

  // Sniff first 1024 bytes for XML/SVG signatures
  let isSniffedSvg = false;
  if (bytes && bytes.length >= 4) {
    let startIdx = 0;
    // Strip UTF-8 BOM if present (EF BB BF)
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      startIdx = 3;
    }
    // Skip leading whitespace / null bytes
    while (
      startIdx < bytes.length &&
      startIdx < 64 &&
      (bytes[startIdx] === 0x20 ||
        bytes[startIdx] === 0x09 ||
        bytes[startIdx] === 0x0a ||
        bytes[startIdx] === 0x0d ||
        bytes[startIdx] === 0x00)
    ) {
      startIdx++;
    }

    const sample = bytes.subarray(startIdx, Math.min(bytes.length, startIdx + 1024));
    const decoder = new TextDecoder('utf-8', { fatal: false });
    const textSample = decoder.decode(sample).trimStart();
    const lowerSample = textSample.toLowerCase();

    if (
      lowerSample.startsWith('<svg') ||
      lowerSample.startsWith('<?xml') ||
      lowerSample.startsWith('<!doctype svg') ||
      lowerSample.includes('<foreignobject') ||
      lowerSample.includes('xmlns="http://www.w3.org/2000/svg"') ||
      lowerSample.includes('xmlns=\'http://www.w3.org/2000/svg\'') ||
      /<svg[\s>]/.test(lowerSample)
    ) {
      isSniffedSvg = true;
    }
  }

  if (isExplicitSvgExt || isExplicitSvgMime || isSniffedSvg) {
    return {
      isSvgOrXml: true,
      title: 'Format SVG Terdeteksi — Bukan Bukti Transfer Asli',
      body: 'Bank dan e-wallet di Indonesia tidak pernah mengeluarkan bukti transfer berformat vektor (.svg). File SVG yang dikirim lewat chat sering dipakai untuk memalsukan struk atau menyisipkan skrip berbahaya.',
    };
  }

  return { isSvgOrXml: false };
}

/**
 * Checks if a file with a non-APK extension (e.g., .jpg, .pdf, .docx) is actually an APK package.
 */
export function detectCamouflagedApk(bytes: Uint8Array, rawName: string = ''): CamouflagedApkResult {
  const ext = (rawName.split('.').pop() ?? '').toLowerCase();
  if (ext === 'apk') {
    return { isCamouflagedApk: false, declaredExtension: 'apk' };
  }

  // Must begin with PK\x03\x04
  if (
    bytes.length >= 30 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04
  ) {
    // Check if the archive contains AndroidManifest.xml or classes.dex
    const sampleLimit = Math.min(bytes.length, 512 * 1024);
    const decoder = new TextDecoder('latin1');
    const headerSlice = decoder.decode(bytes.subarray(0, sampleLimit));

    const hasApkMarkers =
      headerSlice.includes('AndroidManifest.xml') ||
      headerSlice.includes('classes.dex') ||
      headerSlice.includes('resources.arsc');

    if (hasApkMarkers) {
      return {
        isCamouflagedApk: true,
        declaredExtension: ext || 'unknown',
        headline: 'BERBAHAYA • APK MENYAMAR',
        summary: `Berkas berekstensi .${ext.toUpperCase() || 'FOTO'} ini sebenarnya adalah paket instalasi aplikasi Android (.apk) yang disamarkan! Modus penipuan undangan pernikahan atau resi kurir palsu yang dapat membahayakan data perbankan Anda.`,
      };
    }
  }

  return { isCamouflagedApk: false, declaredExtension: ext };
}

/**
 * Checks for unusually large trailing appended data (>64 KB after EOF marker),
 * which is a signature of steganography or polyglot payload smuggling.
 */
export function detectPolyglotAndTrailingPayload(
  bytes: Uint8Array,
  detectedFormat: string,
): PolyglotInspectionResult {
  const TRAILING_THRESHOLD = 64 * 1024; // 64 KB

  if (detectedFormat === 'JPEG') {
    let lastEoi = -1;
    for (let i = bytes.length - 2; i >= 2; i--) {
      if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) {
        lastEoi = i;
        break;
      }
    }
    if (lastEoi !== -1) {
      const trailingBytes = bytes.length - (lastEoi + 2);
      if (trailingBytes > TRAILING_THRESHOLD) {
        return {
          hasPolyglotSmuggling: true,
          trailingBytes,
          warning: `Terdeteksi ${Math.round(trailingBytes / 1024)} KB data tersembunyi setelah akhir gambar JPEG (Indikator Steganografi / Polyglot Smuggling).`,
        };
      }
    }
  } else if (detectedFormat === 'PNG') {
    // Find IEND chunk in PNG
    let iendOffset = -1;
    for (let i = 8; i <= bytes.length - 12; i++) {
      if (
        bytes[i + 4] === 0x49 &&
        bytes[i + 5] === 0x45 &&
        bytes[i + 6] === 0x4e &&
        bytes[i + 7] === 0x44
      ) {
        iendOffset = i;
        break;
      }
    }
    if (iendOffset !== -1) {
      // IEND chunk: 4 bytes len + 4 bytes 'IEND' + 4 bytes CRC = 12 bytes
      const legitimateEnd = iendOffset + 12;
      const trailingBytes = bytes.length - legitimateEnd;
      if (trailingBytes > TRAILING_THRESHOLD) {
        return {
          hasPolyglotSmuggling: true,
          trailingBytes,
          warning: `Terdeteksi ${Math.round(trailingBytes / 1024)} KB data tersembunyi setelah chunk akhir PNG IEND (Indikator Steganografi / Polyglot Smuggling).`,
        };
      }
    }
  }

  return { hasPolyglotSmuggling: false, trailingBytes: 0 };
}

/**
 * Main intake guard inspector called at the entry point of the verification pipeline.
 */
export function inspectFileIntakeGuard(
  bytes: Uint8Array,
  file: { name: string; type: string; size: number },
  detectedFormat: string = 'Tidak Dikenal',
): IntakeSafetyReport {
  const fileNameInfo = sanitizeFileNameWithSpoofCheck(file.name);
  const svgInfo = detectSvgOrXmlVector(bytes, file.name, file.type);
  const camouflagedApk = detectCamouflagedApk(bytes, file.name);
  const polyglotInfo = detectPolyglotAndTrailingPayload(bytes, detectedFormat);

  let isSafeToParse = true;
  let immediateError: string | undefined;

  if (svgInfo.isSvgOrXml) {
    isSafeToParse = false;
    immediateError = svgInfo.body;
  }

  return {
    fileNameInfo,
    svgInfo,
    camouflagedApk,
    polyglotInfo,
    isSafeToParse,
    immediateError,
  };
}
