import exifr from 'exifr';
import { sanitizeUntrustedString, stripPrototypePollution } from '../security/sanitizer';
import type { AiProvenanceReport, ExifReport } from '../types/verification';
import { evaluateAiProvenanceCorpus, type BinaryProvenanceReport } from './binaryScanner';

function toDate(val: unknown): Date | null {
  if (val instanceof Date && !Number.isNaN(val.getTime())) {
    return val;
  }
  if (typeof val === 'string' && val.trim()) {
    // Handle EXIF format "YYYY:MM:DD HH:MM:SS"
    const normalized = val.trim().replace(/^(\d{4}):(\d{2}):(\d{2})/, '$1-$2-$3');
    const d = new Date(normalized);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return null;
}

function formatIsoShort(d: Date | null): string | undefined {
  if (!d) return undefined;
  return d.toISOString().slice(0, 16).replace('T', ' ');
}

export interface ExtendedMetadataReport extends ExifReport {
  hasOpticalCameraTags: boolean;
  opticalTags: string[];
  createDate?: string;
  modifyDate?: string;
  timelineDivergenceMinutes: number | null;
  hasTimelineAnomaly: boolean;
  timelineWarning?: string;
  hasIccProfile: boolean;
  aiDetails: AiProvenanceReport;
}

/**
 * Pure deterministic evaluator for EXIF/XMP/IPTC/ICC metadata & timeline anomalies.
 */
export function evaluateMetadataTimeline(
  parsed: Record<string, unknown> | null,
  binaryReport: BinaryProvenanceReport,
  fileName: string,
  claimedDateMs?: number,
): ExtendedMetadataReport {
  const softwareField = [
    parsed?.Software,
    parsed?.CreatorTool,
    parsed?.ProcessingSoftware,
    parsed?.HistorySoftwareAgent,
    parsed?.Credit,
    parsed?.DigitalSourceType,
  ]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => sanitizeUntrustedString(v, 160))
    .filter(Boolean)
    .join(' | ');

  // Optical camera tags NEVER appear on native phone OS screenshots
  const opticalTags: string[] = [];
  if (parsed?.ExposureTime !== undefined) opticalTags.push('ExposureTime');
  if (parsed?.FNumber !== undefined) opticalTags.push('FNumber');
  if (parsed?.FocalLength !== undefined) opticalTags.push('FocalLength');
  if (parsed?.ISOSpeedRatings !== undefined || parsed?.ISO !== undefined) {
    opticalTags.push('ISOSpeedRatings');
  }
  if (parsed?.LensModel !== undefined) opticalTags.push('LensModel');

  for (const hint of binaryReport.rawCameraHints) {
    if (!opticalTags.includes(hint)) opticalTags.push(hint);
  }

  const hasOpticalCameraTags = opticalTags.length > 0;

  const make =
    typeof parsed?.Make === 'string' ? sanitizeUntrustedString(parsed.Make, 80) || undefined : undefined;
  const model =
    typeof parsed?.Model === 'string' ? sanitizeUntrustedString(parsed.Model, 80) || undefined : undefined;
  const lensModel =
    typeof parsed?.LensModel === 'string'
      ? sanitizeUntrustedString(parsed.LensModel, 100) || undefined
      : undefined;
  const exposureNum = typeof parsed?.ExposureTime === 'number' ? parsed.ExposureTime : undefined;
  const exposureTime =
    exposureNum !== undefined
      ? exposureNum >= 1
        ? `${exposureNum}s`
        : `1/${Math.max(1, Math.round(1 / exposureNum))}s`
      : undefined;

  const dateOrig = toDate(parsed?.DateTimeOriginal);
  const createDate = toDate(parsed?.CreateDate ?? parsed?.DateTimeOriginal);
  const modifyDate = toDate(parsed?.ModifyDate);

  let timelineDivergenceMinutes: number | null = null;
  let hasTimelineAnomaly = false;
  let timelineWarning: string | undefined;

  if (createDate && modifyDate) {
    const diffMin = Math.round((modifyDate.getTime() - createDate.getTime()) / 60000);
    timelineDivergenceMinutes = diffMin;
    if (Math.abs(diffMin) > 10) {
      hasTimelineAnomaly = true;
      timelineWarning = `ModifyDate berselisih ${Math.abs(diffMin)} menit dari CreateDate—indikasi file dibuka & disimpan ulang.`;
    }
  }

  if (
    claimedDateMs &&
    createDate &&
    createDate.getTime() < claimedDateMs - 24 * 60 * 60 * 1000
  ) {
    hasTimelineAnomaly = true;
    timelineWarning =
      'Tanggal pembuatan metadata mendahului tanggal transaksi yang diklaim (>24 jam lebih awal).';
  }

  // Editor/AI cross-check from parsed exifr fields (including Credit, DigitalSourceType, XMP, IPTC)
  let serializedParsed = '';
  if (parsed) {
    try {
      serializedParsed = JSON.stringify(parsed);
    } catch {
      serializedParsed = '';
    }
  }
  const parsedBlob = `${softwareField}\n${serializedParsed}`;
  const exifrAi = evaluateAiProvenanceCorpus(
    parsedBlob,
    parsed ? [...binaryReport.aiDetails.checkedContainers, 'EXIF/XMP/IPTC (exifr)'] : binaryReport.aiDetails.checkedContainers,
  );

  const mergedSignals = Array.from(
    new Set([...binaryReport.aiDetails.matchedSignals, ...exifrAi.matchedSignals]),
  );
  const aiDetected = binaryReport.aiDetails.detected || exifrAi.detected;
  const aiDetails: AiProvenanceReport = {
    detected: aiDetected,
    label: binaryReport.aiDetails.label ?? exifrAi.label,
    matchedSignals: mergedSignals,
    synthIdDetected: binaryReport.aiDetails.synthIdDetected || exifrAi.synthIdDetected,
    c2paDetected: binaryReport.aiDetails.c2paDetected || exifrAi.c2paDetected,
    iptcAiDetected: binaryReport.aiDetails.iptcAiDetected || exifrAi.iptcAiDetected,
    generatorDetected: binaryReport.aiDetails.generatorDetected ?? exifrAi.generatorDetected,
    checkedContainers: exifrAi.checkedContainers,
    note: aiDetected
      ? `Ditemukan tanda provenance AI (${mergedSignals.join(', ')}).`
      : exifrAi.note,
  };

  const detectedAiTrace = binaryReport.detectedAiTrace ?? aiDetails.label;

  let detectedEditor = binaryReport.detectedEditor;
  if (!detectedEditor && softwareField) {
    const edMatch = softwareField.match(
      /(Adobe Photoshop|Photoshop|Canva|PicsArt|GIMP|PixelLab|Snapseed|Remini|Corel|Figma|WPS)/i,
    );
    if (edMatch) {
      detectedEditor = edMatch[1];
    }
  }

  const cameraSignals: string[] = [];
  if (make) cameraSignals.push(`Make: ${make}`);
  if (model) cameraSignals.push(`Model: ${model}`);
  for (const tag of opticalTags) {
    if (!cameraSignals.includes(tag)) cameraSignals.push(tag);
  }
  if (
    cameraSignals.length === 0 &&
    /recapture|foto_layar|img_\d{4}/i.test(fileName.toLowerCase())
  ) {
    cameraSignals.push('Nama file kamera');
  }

  const hasIccProfile = Boolean(parsed?.icc || parsed?.ProfileDescription || parsed?.ColorSpace);

  return {
    make,
    model,
    lensModel,
    exposureTime,
    dateTimeOriginal: formatIsoShort(dateOrig),
    createDate: formatIsoShort(createDate),
    modifyDate: formatIsoShort(modifyDate),
    software: softwareField || undefined,
    detectedEditor,
    detectedAiTrace,
    cameraSignals,
    hasOpticalCameraTags,
    opticalTags,
    timelineDivergenceMinutes,
    hasTimelineAnomaly,
    timelineWarning,
    hasIccProfile,
    aiDetails,
  };
}

/**
 * Layer 2: Parses EXIF, XMP, IPTC, and ICC Profile via exifr and applies deterministic
 * Camera-vs-Screenshot and Timeline Chronology checks.
 */
export async function analyzeExifAndTimeline(
  bytes: Uint8Array,
  binaryReport: BinaryProvenanceReport,
  fileName: string,
  claimedDateMs?: number,
): Promise<ExtendedMetadataReport> {
  let parsed: Record<string, unknown> | null = null;
  try {
    const data = await exifr.parse(bytes, {
      tiff: true,
      xmp: true,
      iptc: true,
      icc: true,
      exif: true,
      jfif: true,
      multiSegment: true,
      mergeOutput: true,
    });
    if (data && typeof data === 'object') {
      parsed = stripPrototypePollution(data as Record<string, unknown>);
    }
  } catch {
    parsed = null;
  }

  return evaluateMetadataTimeline(parsed, binaryReport, fileName, claimedDateMs);
}
