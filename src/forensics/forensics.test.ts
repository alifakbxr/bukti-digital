import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { detectInstitutionFromText } from '../constants/banks';
import { evaluateScamRadar } from '../utils/scamRadar';
import {
  extractJpegAppMarkers,
  extractPngTextChunks,
  inspectJpegEoiTrailing,
  inspectMagicBytes,
  scanBinaryAndProvenance,
} from './binaryScanner';
import { inspectPdfRawFallback, parseApkDocument, parseDocxDocument } from './docInspector';
import { computeBlockZScores } from './elaAnalyzer';
import { compute2dFftMoireMetrics, fft1d } from './fftRecapture';
import { evaluateMetadataTimeline } from './metadataAnalyzer';
import {
  checkRowBaselineAlignment,
  detectRgbPatchAroundBbox,
  parseIndonesianReceiptText,
  type WordBbox,
} from './ocrVerifier';
import { computeWeightedForensicVerdict } from './pipeline';
import {
  buildSampleQrisPayload,
  crc16CcittFalse,
  verifyEmvCoQrisPayload,
} from './qrisAnalyzer';

test('Layer 1: inspectMagicBytes & inspectJpegEoiTrailing & chunk provenance scanner', () => {
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.equal(inspectMagicBytes(pngBytes, 'bukti.png').extensionMatch, true);
  assert.equal(inspectMagicBytes(pngBytes, 'bukti_palsu.jpg').extensionMatch, false);

  // JPEG with 48 non-zero trailing bytes after FF D9
  const jpegWithTrailing = new Uint8Array([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46,
    0xff, 0xd9,
    ...new Array(48).fill(0x41),
  ]);
  const eoiRes = inspectJpegEoiTrailing(jpegWithTrailing);
  assert.equal(eoiRes.trailingBytes, 48);
  assert.equal(eoiRes.hasTrailingAnomaly, true);

  // Clean JPEG ending cleanly at FF D9
  const cleanJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x01, 0x02, 0xff, 0xd9]);
  assert.equal(inspectJpegEoiTrailing(cleanJpeg).hasTrailingAnomaly, false);

  // Structural PNG tEXt chunk extraction
  const textPayload = new TextEncoder().encode('Software\0Canva');
  const len = textPayload.length;
  const pngWithText = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    (len >>> 24) & 0xff,
    (len >>> 16) & 0xff,
    (len >>> 8) & 0xff,
    len & 0xff,
    0x74, 0x45, 0x58, 0x74, // tEXt
    ...textPayload,
    0x00, 0x00, 0x00, 0x00, // dummy CRC
  ]);
  const pngChunks = extractPngTextChunks(pngWithText);
  assert.equal(pngChunks.length, 1);
  assert.match(pngChunks[0], /Canva/);

  const provPng = scanBinaryAndProvenance(pngWithText, 'struk.png');
  assert.equal(provPng.detectedEditor, 'Canva');

  // JPEG APP1 extraction & C2PA scan
  const app1Body = new TextEncoder().encode('Exif..c2pa.claim..trainedAlgorithmicMedia');
  const segLen = app1Body.length + 2;
  const jpegApp = new Uint8Array([
    0xff, 0xd8,
    0xff, 0xe1,
    (segLen >>> 8) & 0xff,
    segLen & 0xff,
    ...app1Body,
    0xff, 0xda,
  ]);
  const markers = extractJpegAppMarkers(jpegApp);
  assert.equal(markers.length, 1);
  assert.match(markers[0], /^APP1:/);
  const provJpg = scanBinaryAndProvenance(jpegApp, 'ai.jpg');
  assert.ok(provJpg.detectedAiTrace);
});

test('Layer 2: evaluateMetadataTimeline distinguishes optical camera recapture & timeline divergence', () => {
  const emptyBin = scanBinaryAndProvenance(
    new Uint8Array([0xff, 0xd8, 0xff, 0xd9]),
    'foto.jpg',
  );

  const cameraMeta = evaluateMetadataTimeline(
    {
      Make: 'Apple',
      Model: 'iPhone 15',
      ExposureTime: 0.016666,
      FNumber: 1.8,
      FocalLength: 26,
      ISOSpeedRatings: 100,
      CreateDate: new Date('2026-12-15T10:00:00Z'),
      ModifyDate: new Date('2026-12-15T10:01:00Z'),
    },
    emptyBin,
    'foto.jpg',
  );
  assert.equal(cameraMeta.hasOpticalCameraTags, true);
  assert.ok(cameraMeta.opticalTags.includes('ExposureTime'));
  assert.ok(cameraMeta.opticalTags.includes('FNumber'));
  assert.equal(cameraMeta.hasTimelineAnomaly, false);

  const editedTimeline = evaluateMetadataTimeline(
    {
      Software: 'Adobe Photoshop 25.0',
      CreateDate: new Date('2026-12-15T10:00:00Z'),
      ModifyDate: new Date('2026-12-15T12:30:00Z'),
    },
    emptyBin,
    'struk.jpg',
  );
  assert.equal(editedTimeline.hasOpticalCameraTags, false);
  assert.equal(editedTimeline.hasTimelineAnomaly, true);
  assert.equal(editedTimeline.timelineDivergenceMinutes, 150);
  assert.equal(editedTimeline.detectedEditor, 'Adobe Photoshop');
});

test('Layer 3: Radix-2 2D FFT detects periodic off-axis screen moire vs smooth digital screenshot', () => {
  const size = 256;

  // Verify 1D FFT identity on DC impulse
  const re = new Float64Array([1, 1, 1, 1]);
  const im = new Float64Array([0, 0, 0, 0]);
  fft1d(re, im);
  assert.equal(Math.round(re[0]), 4);
  assert.equal(Math.round(re[1]), 0);

  // Smooth digital screenshot (soft gradient, zero high-freq moire)
  const smooth = new Float64Array(size * size);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      smooth[y * size + x] = 240 - ((x + y) / (size * 2)) * 20;
    }
  }
  const cleanFft = compute2dFftMoireMetrics(smooth, size);
  assert.equal(cleanFft.isMoireDetected, false);
  assert.ok(cleanFft.moireScore < 0.3);

  // Synthetic LCD screen recapture with periodic off-axis high-frequency sub-pixel grid (fx=44, fy=44 -> r=62.2)
  const moire = new Float64Array(size * size);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const base = 220;
      const carrier =
        18 * Math.cos((2 * Math.PI * (44 * x + 44 * y)) / size) +
        14 * Math.cos((2 * Math.PI * (58 * x - 46 * y)) / size);
      moire[y * size + x] = base + carrier;
    }
  }
  const moireFft = compute2dFftMoireMetrics(moire, size);
  assert.equal(moireFft.isMoireDetected, true);
  assert.ok(moireFft.peakProminence >= 11);
  assert.ok(moireFft.moireScore >= 0.42);
});

test('Layer 4: computeBlockZScores flags pasted anomaly block via Median + MAD (Z >= 3.5)', () => {
  const blocks = new Array(256).fill(0.45);
  // Subtle natural variation across normal blocks
  for (let i = 0; i < 256; i++) {
    blocks[i] = 0.4 + (i % 5) * 0.1;
  }
  // Tampered nominal region block
  blocks[68] = 6.8;
  blocks[69] = 7.4;

  const stats = computeBlockZScores(blocks);
  assert.ok(stats.maxZScore >= 3.5);
  assert.ok(stats.anomalousBlockIndices.includes(68));
  assert.ok(stats.anomalousBlockIndices.includes(69));
});

test('Layer 5: detectRgbPatchAroundBbox, checkRowBaselineAlignment, and parseIndonesianReceiptText', () => {
  const width = 200;
  const height = 120;
  const rgba = new Uint8ClampedArray(width * height * 4);
  // White receipt background (#FFFFFF)
  for (let i = 0; i < width * height; i++) {
    rgba[i * 4] = 255;
    rgba[i * 4 + 1] = 255;
    rgba[i * 4 + 2] = 255;
    rgba[i * 4 + 3] = 255;
  }
  // Paint cover-up patch (#DCE1EA, ΔRGB ~ 43 vs #FFFFFF) behind bbox (60..140, 40..70)
  for (let y = 38; y <= 76; y++) {
    for (let x = 55; x <= 145; x++) {
      const p = (y * width + x) * 4;
      rgba[p] = 220;
      rgba[p + 1] = 225;
      rgba[p + 2] = 234;
    }
  }
  const boxes: WordBbox[] = [
    { text: '600.000', confidence: 95, bbox: { x0: 66, y0: 46, x1: 136, y1: 64 } },
  ];
  const patchRes = detectRgbPatchAroundBbox(rgba, width, height, boxes);
  assert.equal(patchRes.hasPatchAnomaly, true);
  assert.ok(patchRes.maxDeltaRgb > 12);

  // Baseline alignment check: aligned vs misaligned (|Δy| > 3px)
  const aligned = checkRowBaselineAlignment([
    [
      { text: 'Rp', confidence: 98, bbox: { x0: 10, y0: 20, x1: 30, y1: 40 } },
      { text: '150.000', confidence: 98, bbox: { x0: 34, y0: 20, x1: 100, y1: 41 } },
    ],
  ]);
  assert.equal(aligned.isAligned, true);

  const misaligned = checkRowBaselineAlignment([
    [
      { text: 'Rp', confidence: 98, bbox: { x0: 10, y0: 20, x1: 30, y1: 40 } },
      { text: '600.000', confidence: 98, bbox: { x0: 34, y0: 25, x1: 100, y1: 46 } },
    ],
  ]);
  assert.equal(misaligned.isAligned, false);
  assert.ok(misaligned.maxDeltaYPx > 3);

  // Indonesian receipt OCR parser
  const parsed = parseIndonesianReceiptText(`
    BRI BRImo
    Nominal Rp 60.000
    Biaya Admin Rp 0
    Total Bayar Rp 600.000
    Rekening 5420123491
  `);
  assert.equal(parsed.status, 'mismatch');
  assert.equal(parsed.maskedAccount, '5420••••91');
});

test('Layer 6: EMVCo QRIS TLV decoder & ISO/IEC 13239 CRC-16 CCITT-FALSE verification', () => {
  assert.equal(crc16CcittFalse('123456789'), '29B1');

  const validPayload = buildSampleQrisPayload('Kopi Senja UMKM', 'Bandung', 275000);
  const validRes = verifyEmvCoQrisPayload(validPayload);
  assert.equal(validRes.kind, 'qris');
  assert.equal(validRes.merchantName, 'Kopi Senja UMKM');
  assert.equal(validRes.merchantCity, 'Bandung');
  assert.equal(validRes.amount, 275000);
  assert.equal(validRes.crcValid, true);

  // Tamper 1 character in the merchant name while keeping original CRC -> CRC-16 must fail
  const tamperedPayload = validPayload.replace('Kopi Senja UMKM', 'Kopi Palsu UMKM');
  const tamperedRes = verifyEmvCoQrisPayload(tamperedPayload);
  assert.equal(tamperedRes.kind, 'qris');
  assert.equal(tamperedRes.crcValid, false);
  assert.ok(tamperedRes.warning);

  // Quishing URL detection
  const quishing = verifyEmvCoQrisPayload('https://bit.ly/hadiah-qris.apk');
  assert.equal(quishing.kind, 'url');
  assert.equal(quishing.isSuspiciousUrl, true);
});

test('Layer 7: PDF & DOCX inspectors extract metadata, text, and malicious external links', async () => {
  const zip = new JSZip();
  zip.file(
    'docProps/core.xml',
    '<?xml version="1.0"?><cp:coreProperties><dc:creator>Admin Tilang</dc:creator><cp:revision>4</cp:revision></cp:coreProperties>',
  );
  zip.file(
    'docProps/app.xml',
    '<?xml version="1.0"?><Properties><Application>WPS Office</Application></Properties>',
  );
  zip.file(
    'word/document.xml',
    '<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Surat Tilang ETLE Resmi</w:t></w:r></w:p></w:body></w:document>',
  );
  zip.file(
    'word/_rels/document.xml.rels',
    '<?xml version="1.0"?><Relationships><Relationship Id="rId1" Target="https://etle-cek.example.com/tilang.apk" TargetMode="External"/></Relationships>',
  );
  const docxBytes = await zip.generateAsync({ type: 'uint8array' });
  const docxReport = await parseDocxDocument(docxBytes);
  assert.equal(docxReport.application, 'WPS Office');
  assert.equal(docxReport.hasSuspiciousSignals, true);
  assert.equal(docxReport.uris[0], 'hxxps://etle-cek[.]example[.]com/tilang[.]apk');

  const pdfBytes = new TextEncoder().encode(
    '%PDF-1.7\n<< /Creator (Canva) /CreationDate (D:20261215143000) /URI (https://coretax-palsu.example.com/apk) >>',
  );
  const pdfReport = inspectPdfRawFallback(pdfBytes);
  assert.equal(pdfReport.creator, 'Canva');
  assert.equal(pdfReport.hasSuspiciousUri, true);
  assert.equal(pdfReport.uris[0], 'hxxps://coretax-palsu[.]example[.]com/apk');

  // APK inspection (Undangan Nikah .apk with READ_SMS + Telegram C2 URL)
  const apkZip = new JSZip();
  apkZip.file('AndroidManifest.xml', 'android.permission.READ_SMS android.permission.RECEIVE_SMS');
  apkZip.file('classes.dex', 'Undangan Pernikahan https://api.telegram.org/bot123456/sendMessage');
  const apkBytes = await apkZip.generateAsync({ type: 'uint8array' });
  const apkMagic = inspectMagicBytes(apkBytes, 'Undangan_Nikah.apk');
  assert.equal(apkMagic.detectedFormat, 'APK');
  assert.equal(apkMagic.extensionMatch, true);

  const apkReport = await parseApkDocument(apkBytes);
  assert.equal(apkReport.hasAndroidManifest, true);
  assert.equal(apkReport.hasClassesDex, true);
  assert.ok(apkReport.dangerousPermissions.includes('READ_SMS'));
  assert.equal(apkReport.hasSuspiciousSignals, true);
  assert.match(apkReport.uris[0] ?? '', /hxxps:\/\/api\[.\]telegram\[.\]org/);
});

test('Pipeline Decision Engine: hard overrides vs physical recapture vs clean AMAN', () => {
  const baseMagic = { detectedFormat: 'PNG' as const, expectedFormat: 'PNG', extensionMatch: true };

  // 1. Clean native screenshot -> AMAN
  const clean = computeWeightedForensicVerdict({
    magicByteInfo: baseMagic,
    trailingBytesAfterEoi: null,
    hasTrailingAnomaly: false,
    detectedAiTrace: null,
    detectedEditor: null,
    hasOpticalCameraTags: false,
    opticalCameraTags: [],
    cameraLabel: null,
    hasTimelineAnomaly: false,
    timelineDivergenceMinutes: 0,
    fftReport: { moireScore: 0.08, highFreqPeriodicRatio: 0.004, peakProminence: 3.1, edgeSharpness: 8, isMoireDetected: false },
    elaReport: { maxZScore: 2.1, anomalousBlockCount: 0, hotspotRatio: 0.008 },
    ocrReport: {
      status: 'matched',
      nominal: 150000,
      total: 150000,
      rgbPatch: { hasPatchAnomaly: false, maxDeltaRgb: 1.2 },
      baselineAlignment: { isAligned: true, maxDeltaYPx: 0.5, maxHeightDiffPx: 0.4 },
    },
    qrisReport: null,
  });
  assert.equal(clean.verdict, 'AMAN');
  assert.equal(clean.hardOverrides.length, 0);
  assert.ok(clean.riskScore < 20);

  // 2. QRIS CRC-16 tampering triggers Hard Override -> TERDETEKSI_EDITAN
  const crcFail = computeWeightedForensicVerdict({
    magicByteInfo: baseMagic,
    trailingBytesAfterEoi: null,
    hasTrailingAnomaly: false,
    detectedAiTrace: null,
    detectedEditor: null,
    hasOpticalCameraTags: false,
    opticalCameraTags: [],
    cameraLabel: null,
    hasTimelineAnomaly: false,
    timelineDivergenceMinutes: 0,
    fftReport: null,
    elaReport: null,
    ocrReport: {
      status: 'matched',
      nominal: 275000,
      total: 275000,
      rgbPatch: { hasPatchAnomaly: false, maxDeltaRgb: 0 },
      baselineAlignment: { isAligned: true, maxDeltaYPx: 0, maxHeightDiffPx: 0 },
    },
    qrisReport: {
      rawPayload: '000201...',
      kind: 'qris',
      crcValid: false,
      crcActual: 'AAAA',
      crcExpected: 'B12C',
      isSuspiciousUrl: false,
    },
  });
  assert.equal(crcFail.verdict, 'TERDETEKSI_EDITAN');
  assert.ok(crcFail.riskScore >= 75);
  assert.equal(crcFail.technicalEvidence.qrisCrcValid, false);

  // 3. Optical camera tags + 2D FFT moire without edit triggers -> PERLU_CEK_MUTASI
  const recapture = computeWeightedForensicVerdict({
    magicByteInfo: baseMagic,
    trailingBytesAfterEoi: null,
    hasTrailingAnomaly: false,
    detectedAiTrace: null,
    detectedEditor: null,
    hasOpticalCameraTags: true,
    opticalCameraTags: ['ExposureTime', 'FNumber'],
    cameraLabel: 'Apple iPhone 15',
    hasTimelineAnomaly: false,
    timelineDivergenceMinutes: 0,
    fftReport: { moireScore: 0.72, highFreqPeriodicRatio: 0.08, peakProminence: 14.5, edgeSharpness: 12, isMoireDetected: true },
    elaReport: { maxZScore: 2.5, anomalousBlockCount: 0, hotspotRatio: 0.015 },
    ocrReport: {
      status: 'matched',
      nominal: 275000,
      total: 275000,
      rgbPatch: { hasPatchAnomaly: false, maxDeltaRgb: 2.0 },
      baselineAlignment: { isAligned: true, maxDeltaYPx: 1.0, maxHeightDiffPx: 0.5 },
    },
    qrisReport: null,
  });
  assert.equal(recapture.verdict, 'PERLU_CEK_MUTASI');
  assert.equal(recapture.recaptureSignals.length, 2);

  // 4. Institution detection + ScamRadar integration
  assert.equal(detectInstitutionFromText('bukti_byond_bsi.png'), 'BSI (BYOND by BSI)');
  const alerts = evaluateScamRadar({
    hasEditorTrace: false,
    hasAiTrace: false,
    isRecapture: false,
    hasRgbPatchAnomaly: true,
    hasFftMoire: true,
    qrisReport: {
      rawPayload: '000201...',
      kind: 'qris',
      crcValid: false,
      isSuspiciousUrl: false,
    },
  });
  assert.equal(alerts.find((a) => a.id === 'edited_receipt')?.triggered, true);
  assert.equal(alerts.find((a) => a.id === 'screen_recapture')?.triggered, true);
  assert.equal(alerts.find((a) => a.id === 'quishing_qris')?.triggered, true);
});

import { deflateSync } from 'node:zlib';
import {
  evaluateAiProvenanceCorpus,
  extractWebpChunks,
  scanBinaryAndProvenanceAsync,
} from './binaryScanner';
import { detectChatRecompression } from './whatsappDetector';

test('SynthID & AI Provenance: detects Google SynthID, C2PA caBX/APP11, PNG zTXt, WebP XMP/JUMB, and AI generators', async () => {
  // 1. PNG with caBX (C2PA box) + zlib-compressed zTXt containing SynthID / Google AI credit
  const zPayload = new Uint8Array([
    ...new TextEncoder().encode('Credit'),
    0x00,
    0x00, // compression method 0 (zlib)
    ...deflateSync(Buffer.from('Made with Google AI - SynthID Watermark Verified', 'utf8')),
  ]);
  const cabxPayload = new TextEncoder().encode('c2pa.claim..trainedAlgorithmicMedia');
  const buildPngChunk = (type: string, data: Uint8Array) => {
    const t = new TextEncoder().encode(type);
    const len = data.length;
    return new Uint8Array([
      (len >>> 24) & 0xff,
      (len >>> 16) & 0xff,
      (len >>> 8) & 0xff,
      len & 0xff,
      ...t,
      ...data,
      0x00,
      0x00,
      0x00,
      0x00,
    ]);
  };

  const pngSynthId = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    ...buildPngChunk('caBX', cabxPayload),
    ...buildPngChunk('zTXt', zPayload),
    ...buildPngChunk('IEND', new Uint8Array(0)),
  ]);
  const pngAsyncReport = await scanBinaryAndProvenanceAsync(pngSynthId, 'ai_struk.png');
  assert.equal(pngAsyncReport.aiDetails.detected, true);
  assert.equal(pngAsyncReport.aiDetails.synthIdDetected, true);
  assert.equal(pngAsyncReport.aiDetails.c2paDetected, true);
  assert.equal(pngAsyncReport.aiDetails.iptcAiDetected, true);
  assert.match(pngAsyncReport.detectedAiTrace ?? '', /SynthID/i);

  // 2. WebP RIFF with XMP & JUMB chunks containing Google Generative AI + IPTC DigitalSourceType
  const xmpText = '<x:xmpmeta><iptcExt:DigitalSourceType>http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia</iptcExt:DigitalSourceType><photoshop:Credit>Made with Google AI</photoshop:Credit></x:xmpmeta>';
  const xmpBytes = new TextEncoder().encode(xmpText);
  const riffSize = 4 + 8 + xmpBytes.length + (xmpBytes.length % 2);
  const webpBytes = new Uint8Array([
    0x52, 0x49, 0x46, 0x46, // RIFF
    riffSize & 0xff,
    (riffSize >>> 8) & 0xff,
    (riffSize >>> 16) & 0xff,
    (riffSize >>> 24) & 0xff,
    0x57, 0x45, 0x42, 0x50, // WEBP
    0x58, 0x4d, 0x50, 0x20, // 'XMP '
    xmpBytes.length & 0xff,
    (xmpBytes.length >>> 8) & 0xff,
    (xmpBytes.length >>> 16) & 0xff,
    (xmpBytes.length >>> 24) & 0xff,
    ...xmpBytes,
    ...(xmpBytes.length % 2 === 1 ? [0x00] : []),
  ]);
  const webpChunks = extractWebpChunks(webpBytes);
  assert.equal(webpChunks.length, 1);
  const webpReport = await scanBinaryAndProvenanceAsync(webpBytes, 'foto_ai.webp');
  assert.equal(webpReport.aiDetails.detected, true);
  assert.equal(webpReport.aiDetails.synthIdDetected, true);
  assert.equal(webpReport.aiDetails.iptcAiDetected, true);

  // 3. JPEG APP11 JUMBF / ChatGPT / Stable Diffusion / Firefly / Clean check
  const sdEval = evaluateAiProvenanceCorpus('Steps: 28, Sampler: Euler a, CFG scale: 7.0, Seed: 42');
  assert.equal(sdEval.detected, true);
  assert.equal(sdEval.generatorDetected, 'Stable Diffusion / ComfyUI');

  const gptEval = evaluateAiProvenanceCorpus('c2pa.actions..OpenAI..ChatGPT');
  assert.equal(gptEval.detected, true);
  assert.equal(gptEval.c2paDetected, true);
  assert.equal(gptEval.generatorDetected, 'OpenAI / ChatGPT / DALL-E');

  const cleanEval = evaluateAiProvenanceCorpus('Screenshot_20261216_BCA_Mobile.png');
  assert.equal(cleanEval.detected, false);
  assert.equal(cleanEval.synthIdDetected, false);
  assert.equal(cleanEval.label, null);
});

test('WhatsApp Detector: flags WA/Telegram filenames and stripped-EXIF chat dimensions', () => {
  const waRes = detectChatRecompression(
    'WhatsApp Image 2026-12-16 at 09.15.02.jpeg',
    { width: 1280, height: 720 },
    undefined,
    true,
  );
  assert.equal(waRes.isChatCompressed, true);
  assert.equal(waRes.chatApp, 'WhatsApp');

  const strippedRes = detectChatRecompression(
    'bukti_transfer.jpg',
    { width: 1600, height: 900 },
    { detectedEditor: null, detectedAiTrace: null, cameraSignals: [] },
    true,
  );
  assert.equal(strippedRes.isChatCompressed, true);
  assert.equal(strippedRes.chatApp, 'Aplikasi Chat');

  const nativeCamera = detectChatRecompression(
    'IMG_20261216.jpg',
    { width: 4000, height: 3000 },
    { make: 'Apple', model: 'iPhone 15', detectedEditor: null, detectedAiTrace: null, cameraSignals: ['Make: Apple'] },
    true,
  );
  assert.equal(nativeCamera.isChatCompressed, false);
});

