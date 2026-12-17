import { sanitizeUntrustedString } from '../security/sanitizer';
import type { AiProvenanceReport, MagicByteReport } from '../types/verification';

export interface BinaryProvenanceReport {
  magicByteInfo: MagicByteReport;
  trailingBytesAfterEoi: number | null;
  hasTrailingAnomaly: boolean;
  pngTextChunks: string[];
  jpegAppMarkers: string[];
  webpChunks: string[];
  detectedAiTrace: string | null;
  aiDetails: AiProvenanceReport;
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
 * Parses structural PNG metadata chunks (tEXt, iTXt, zTXt, caBX for C2PA, eXIf, jumb)
 * across the entire PNG chunk chain without stopping at IDAT.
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

  while (offset + 12 <= bytes.length && chunks.length < 80) {
    const length =
      ((bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3]) >>>
      0;
    const type = decoder.decode(bytes.subarray(offset + 4, offset + 8));
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;

    if (dataEnd + 4 > bytes.length) break;

    if (
      type === 'tEXt' ||
      type === 'iTXt' ||
      type === 'zTXt' ||
      type === 'caBX' ||
      type === 'jumb' ||
      type === 'eXIf'
    ) {
      const sampleLen = Math.min(length, 65536);
      chunks.push(`${type}:${decoder.decode(bytes.subarray(dataStart, dataStart + sampleLen))}`);
    }
    if (type === 'IEND') break;
    offset = dataEnd + 4; // skip CRC
  }
  return chunks;
}

/**
 * Decompresses zlib-compressed PNG zTXt and compressed iTXt chunks using Web Streams DecompressionStream
 * so hidden SynthID / C2PA / AI prompt chunks inside compressed PNG metadata are readable.
 */
async function inflateZlibBytes(compressed: Uint8Array): Promise<string | null> {
  if (typeof DecompressionStream === 'undefined' || compressed.length < 2) {
    return null;
  }
  try {
    const copy = new Uint8Array(compressed.byteLength);
    copy.set(compressed);
    const ds = new DecompressionStream('deflate');
    const stream = new Blob([copy.buffer]).stream().pipeThrough(ds);
    const decompressedBuf = await new Response(stream).arrayBuffer();
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(decompressedBuf));
  } catch {
    return null;
  }
}

export async function extractPngCompressedTextAsync(bytes: Uint8Array): Promise<string[]> {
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
  const out: string[] = [];
  let offset = 8;

  while (offset + 12 <= bytes.length && out.length < 32) {
    const length =
      ((bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3]) >>>
      0;
    const type = decoder.decode(bytes.subarray(offset + 4, offset + 8));
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) break;

    if (type === 'zTXt' && length > 3 && length <= 256 * 1024) {
      const payload = bytes.subarray(dataStart, dataEnd);
      const nullIdx = payload.indexOf(0);
      if (nullIdx > 0 && nullIdx + 2 < payload.length && payload[nullIdx + 1] === 0) {
        const keyword = decoder.decode(payload.subarray(0, nullIdx));
        const inflated = await inflateZlibBytes(payload.subarray(nullIdx + 2));
        if (inflated) {
          out.push(`zTXt(${keyword}):${inflated.slice(0, 32768)}`);
        }
      }
    } else if (type === 'iTXt' && length > 6 && length <= 512 * 1024) {
      const payload = bytes.subarray(dataStart, dataEnd);
      const nullIdx = payload.indexOf(0);
      if (nullIdx > 0 && nullIdx + 3 < payload.length) {
        const keyword = decoder.decode(payload.subarray(0, nullIdx));
        const compressionFlag = payload[nullIdx + 1];
        const compressionMethod = payload[nullIdx + 2];
        if (compressionFlag === 1 && compressionMethod === 0) {
          const langNull = payload.indexOf(0, nullIdx + 3);
          const transNull = langNull !== -1 ? payload.indexOf(0, langNull + 1) : -1;
          if (transNull !== -1 && transNull + 1 < payload.length) {
            const inflated = await inflateZlibBytes(payload.subarray(transNull + 1));
            if (inflated) {
              out.push(`iTXt(${keyword}):${inflated.slice(0, 32768)}`);
            }
          }
        }
      }
    }

    if (type === 'IEND') break;
    offset = dataEnd + 4;
  }

  return out;
}

/**
 * Parses JPEG APP1..APP15 markers (including APP1 EXIF/XMP & APP11 JUMBF/C2PA) and COM (0xFE) up to SOS (0xFFDA).
 */
export function extractJpegAppMarkers(bytes: Uint8Array): string[] {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return [];
  }
  const decoder = new TextDecoder('latin1');
  const markers: string[] = [];
  let offset = 2;

  while (offset + 4 <= bytes.length && markers.length < 64) {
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

    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) {
      const label = marker === 0xfe ? 'COM' : `APP${marker - 0xe0}`;
      const bodyStart = offset + 4;
      const bodyLen = Math.min(segLen - 2, 65536);
      markers.push(`${label}:${decoder.decode(bytes.subarray(bodyStart, bodyStart + bodyLen))}`);
    }
    offset += 2 + segLen;
  }
  return markers;
}

/**
 * Parses WebP RIFF chunks (XMP , EXIF, JUMB, C2PA, ICCP) which carry SynthID & C2PA metadata in WebP images.
 */
export function extractWebpChunks(bytes: Uint8Array): string[] {
  if (
    bytes.length < 20 ||
    bytes[0] !== 0x52 ||
    bytes[1] !== 0x49 ||
    bytes[2] !== 0x46 ||
    bytes[3] !== 0x46 ||
    bytes[8] !== 0x57 ||
    bytes[9] !== 0x45 ||
    bytes[10] !== 0x42 ||
    bytes[11] !== 0x50
  ) {
    return [];
  }

  const decoder = new TextDecoder('latin1');
  const chunks: string[] = [];
  let offset = 12;

  while (offset + 8 <= bytes.length && chunks.length < 48) {
    const fourCC = decoder.decode(bytes.subarray(offset, offset + 4));
    const chunkSize =
      (bytes[offset + 4] |
        (bytes[offset + 5] << 8) |
        (bytes[offset + 6] << 16) |
        (bytes[offset + 7] << 24)) >>>
      0;
    const dataStart = offset + 8;
    const dataEnd = Math.min(bytes.length, dataStart + chunkSize);

    if (
      fourCC === 'XMP ' ||
      fourCC === 'EXIF' ||
      fourCC === 'JUMB' ||
      fourCC === 'jumb' ||
      fourCC === 'C2PA' ||
      fourCC === 'c2pa'
    ) {
      const sampleLen = Math.min(dataEnd - dataStart, 65536);
      chunks.push(`${fourCC.trim()}:${decoder.decode(bytes.subarray(dataStart, dataStart + sampleLen))}`);
    }

    const paddedSize = chunkSize + (chunkSize % 2);
    if (dataStart + paddedSize <= offset) break;
    offset = dataStart + paddedSize;
  }

  return chunks;
}

function decodeRawHeadTail(bytes: Uint8Array): string {
  const head = bytes.subarray(0, Math.min(bytes.length, 384 * 1024));
  const tailStart = Math.max(head.length, bytes.length - 192 * 1024);
  const tail = bytes.subarray(tailStart);
  const decoder = new TextDecoder('latin1');
  return `${decoder.decode(head)}\n${decoder.decode(tail)}`;
}

/**
 * Evaluates a metadata/chunk text corpus for SynthID, C2PA Content Credentials, IPTC DigitalSourceType,
 * and AI image generator signatures (Google AI/Gemini/Imagen, OpenAI/ChatGPT/DALL-E, Firefly, Midjourney, Stable Diffusion, etc.).
 */
export function evaluateAiProvenanceCorpus(
  corpus: string,
  checkedContainers: string[] = ['Header Biner'],
): AiProvenanceReport {
  const matchedSignals: string[] = [];

  const hasSynthIdKeyword = /synth[-_ ]?id|synthid_watermark|google\.synthid/i.test(corpus);
  const hasMadeWithGoogleAi =
    /made with google ai|google generative ai|credit[^a-z0-9]{0,24}google ai|\bimagen[-_ ]?[234]?\b|\bgemini[-_ ]?(?:image|flash|pro|nano|imagen)/i.test(
      corpus,
    );
  const synthIdDetected = hasSynthIdKeyword || hasMadeWithGoogleAi;

  const c2paDetected =
    /c2pa\.claim|c2pa\.assertions|c2pa\.actions|c2pa\.signature|c2pa\.hash\.data|c2pa\.created|c2pa\.edited|contentcredentials|\bcabx\b|\bjumbf\b/i.test(
      corpus,
    );

  const hasTrainedAlgo = /trainedAlgorithmicMedia/i.test(corpus);
  const hasCompositeAlgo = /compositeWithTrainedAlgorithmicMedia/i.test(corpus);
  const hasAlgoMedia = /digitalsourcetype\/algorithmicMedia/i.test(corpus);
  const iptcAiDetected = hasTrainedAlgo || hasCompositeAlgo || hasAlgoMedia;

  let generatorDetected: string | null = null;
  if (hasSynthIdKeyword || hasMadeWithGoogleAi) {
    generatorDetected = 'Google SynthID / Google AI';
  } else if (/openai|chatgpt|gpt-4o|gpt-image|dall[·-]?e|truepic/i.test(corpus)) {
    generatorDetected = 'OpenAI / ChatGPT / DALL-E';
  } else if (/adobe firefly|firefly|generative fill|generative expand/i.test(corpus)) {
    generatorDetected = 'Adobe Firefly (AI)';
  } else if (/midjourney|\bmj\s*v[4567]\b/i.test(corpus)) {
    generatorDetected = 'Midjourney';
  } else if (
    /stable diffusion|automatic1111|comfyui|invokeai|fooocus|novelai|civitai|\bflux\.?1\b/i.test(
      corpus,
    ) ||
    (/Steps:\s*\d+/i.test(corpus) && /Sampler:/i.test(corpus) && /CFG scale:/i.test(corpus))
  ) {
    generatorDetected = 'Stable Diffusion / ComfyUI';
  } else if (/imagine with meta ai|edited with meta ai|\bmeta ai\b/i.test(corpus)) {
    generatorDetected = 'Meta AI';
  } else if (/\bgrok\b.*\bxai\b|created with grok/i.test(corpus)) {
    generatorDetected = 'Grok / xAI';
  } else if (/bing image creator|microsoft designer/i.test(corpus)) {
    generatorDetected = 'Microsoft Designer / Bing AI';
  } else if (/ideogram|recraft|leonardo\.ai|dreamina|kling\s*ai|canva magic/i.test(corpus)) {
    generatorDetected = 'Generator Gambar AI';
  }

  if (hasSynthIdKeyword) matchedSignals.push('SynthID Marker');
  if (hasMadeWithGoogleAi) matchedSignals.push('Made with Google AI / Imagen');
  if (c2paDetected) matchedSignals.push('C2PA / JUMBF Content Credentials');
  if (hasCompositeAlgo) {
    matchedSignals.push('IPTC compositeWithTrainedAlgorithmicMedia');
  } else if (hasTrainedAlgo) {
    matchedSignals.push('IPTC trainedAlgorithmicMedia');
  } else if (hasAlgoMedia) {
    matchedSignals.push('IPTC algorithmicMedia');
  }
  if (generatorDetected && !matchedSignals.some((s) => s.includes(generatorDetected!))) {
    matchedSignals.push(generatorDetected);
  }

  const detected = synthIdDetected || c2paDetected || iptcAiDetected || Boolean(generatorDetected);

  let label: string | null = null;
  if (synthIdDetected && c2paDetected) {
    label = 'SynthID & C2PA (Google AI)';
  } else if (synthIdDetected) {
    label = hasSynthIdKeyword
      ? 'SynthID (Google DeepMind AI)'
      : 'Google AI / SynthID (Made with Google AI)';
  } else if (c2paDetected && generatorDetected) {
    label = `C2PA (${generatorDetected})`;
  } else if (c2paDetected) {
    label = 'C2PA / JUMBF Content Credentials';
  } else if (generatorDetected) {
    label = generatorDetected;
  } else if (hasCompositeAlgo) {
    label = 'Editan AI (IPTC compositeWithTrainedAlgorithmicMedia)';
  } else if (hasTrainedAlgo) {
    label = 'AI Generatif (IPTC trainedAlgorithmicMedia)';
  } else if (hasAlgoMedia) {
    label = 'Media Algoritmik AI (IPTC)';
  }

  const note = detected
    ? `Ditemukan tanda provenance AI pada struktur berkas (${matchedSignals.join(', ')}).`
    : 'Tidak ditemukan metadata SynthID, C2PA Content Credentials, IPTC trainedAlgorithmicMedia, maupun tanda tangan generator AI pada struktur berkas. (Catatan: jika gambar sudah dikompres WhatsApp atau di-screenshot ulang, watermark piksel SynthID yang tersembunyi tanpa metadata tidak bisa dibaca offline di browser.)';

  return {
    detected,
    label,
    matchedSignals,
    synthIdDetected,
    c2paDetected,
    iptcAiDetected,
    generatorDetected,
    checkedContainers,
    note,
  };
}

function buildBinaryReportFromCorpus(
  bytes: Uint8Array,
  fileName: string,
  extraChunks: string[] = [],
): BinaryProvenanceReport {
  const magicByteInfo = inspectMagicBytes(bytes, fileName);
  const isJpeg = magicByteInfo.detectedFormat === 'JPEG';
  const isPng = magicByteInfo.detectedFormat === 'PNG';
  const isWebp = magicByteInfo.detectedFormat === 'WebP';

  const eoi = isJpeg ? inspectJpegEoiTrailing(bytes) : { trailingBytes: null, hasTrailingAnomaly: false };
  const pngTextChunks = isPng ? extractPngTextChunks(bytes) : [];
  const jpegAppMarkers = isJpeg ? extractJpegAppMarkers(bytes) : [];
  const webpChunks = isWebp ? extractWebpChunks(bytes) : [];

  const checkedContainers = ['Header Biner'];
  if (jpegAppMarkers.length > 0) checkedContainers.push(`JPEG (${jpegAppMarkers.length} segmen APP/COM)`);
  if (pngTextChunks.length > 0) checkedContainers.push(`PNG (${pngTextChunks.length} chunk teks/caBX/eXIf)`);
  if (webpChunks.length > 0) checkedContainers.push(`WebP (${webpChunks.length} chunk XMP/EXIF/JUMB)`);
  if (extraChunks.length > 0) checkedContainers.push(`PNG terkompresi (${extraChunks.length} chunk)`);

  const rawSlice = decodeRawHeadTail(bytes);
  const corpus = [rawSlice, ...pngTextChunks, ...extraChunks, ...jpegAppMarkers, ...webpChunks].join('\n');

  const aiDetails = evaluateAiProvenanceCorpus(corpus, checkedContainers);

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
    pngTextChunks: [...pngTextChunks, ...extraChunks].map((c) => c.slice(0, 120)),
    jpegAppMarkers: jpegAppMarkers.map((m) => m.split(':')[0]),
    webpChunks: webpChunks.map((w) => w.split(':')[0]),
    detectedAiTrace: aiDetails.label,
    aiDetails,
    detectedEditor,
    rawCameraHints,
  };
}

export function scanBinaryAndProvenance(
  bytes: Uint8Array,
  fileName: string,
): BinaryProvenanceReport {
  return buildBinaryReportFromCorpus(bytes, fileName);
}

/**
 * Full async provenance scan that also decompresses zlib PNG zTXt / compressed iTXt chunks
 * to uncover hidden SynthID, C2PA, or Stable Diffusion prompts.
 */
export async function scanBinaryAndProvenanceAsync(
  bytes: Uint8Array,
  fileName: string,
): Promise<BinaryProvenanceReport> {
  const isPng =
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47;
  const extraChunks = isPng ? await extractPngCompressedTextAsync(bytes) : [];
  return buildBinaryReportFromCorpus(bytes, fileName, extraChunks);
}
