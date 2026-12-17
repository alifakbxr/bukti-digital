export type VerdictType = 'AMAN' | 'PERLU_CEK_MUTASI' | 'TERDETEKSI_EDITAN';

export type SignalStatus = 'clean' | 'warning' | 'danger';

export interface CheckSignal {
  id: 'capture_source' | 'editor_trace' | 'arithmetic';
  label: string;
  status: SignalStatus;
  valueLabel: string;
  explanation: string;
}

export interface AnomalyRegion {
  /** Normalized coordinates (0 to 1) relative to image dimensions */
  x: number;
  y: number;
  width: number;
  height: number;
  label: string;
  severity: 'warning' | 'danger';
}

export interface MagicByteReport {
  detectedFormat: 'JPEG' | 'PNG' | 'WebP' | 'PDF' | 'DOCX' | 'APK' | 'Tidak Dikenal';
  expectedFormat: string;
  extensionMatch: boolean;
  spoofWarning?: string;
}

export interface ExifReport {
  make?: string;
  model?: string;
  lensModel?: string;
  exposureTime?: string;
  dateTimeOriginal?: string;
  software?: string;
  detectedEditor: string | null;
  detectedAiTrace: string | null;
  cameraSignals: string[];
}

export interface QrisReport {
  rawPayload: string;
  kind: 'qris' | 'url' | 'text';
  merchantName?: string;
  merchantCity?: string;
  countryCode?: string;
  amount?: number;
  acquirerDomain?: string;
  crcValid?: boolean;
  crcActual?: string;
  crcExpected?: string;
  isSuspiciousUrl: boolean;
  warning?: string;
}

export interface TechnicalEvidence {
  riskScore: number;
  hardOverrides: string[];
  recaptureSignals: string[];
  elaZScoreMax: number | null;
  elaAnomalousBlocks: number | null;
  fftMoireScore: number | null;
  fftPeakProminence: number | null;
  rgbPatchMaxDelta: number | null;
  baselineMaxDeltaPx: number | null;
  exifTimelineDeltaMin: number | null;
  opticalCameraTags: string[];
  trailingBytesAfterEoi: number | null;
  qrisCrcValid: boolean | null;
  qrisCrcDetail?: string;
}

export interface OcrReport {
  status: 'matched' | 'mismatch' | 'partial' | 'unavailable';
  extractedBank?: string | null;
  nominal?: number;
  adminFee?: number;
  total?: number;
  referenceId?: string;
  timestampText?: string;
  maskedAccount?: string;
  snippet?: string;
  arithmeticConsistent?: boolean;
}

export interface PdfInspectionReport {
  creator?: string;
  producer?: string;
  creationDate?: string;
  modDate?: string;
  pageCount?: number;
  textPreview?: string;
  uris: string[];
  hasSuspiciousUri: boolean;
  guardWarning?: string;
}

export interface DocxInspectionReport {
  creator?: string;
  lastModifiedBy?: string;
  revision?: string;
  application?: string;
  created?: string;
  modified?: string;
  uris: string[];
  textPreview?: string;
  hasSuspiciousSignals: boolean;
  guardWarning?: string;
}

export interface ApkInspectionReport {
  entryCount: number;
  hasAndroidManifest: boolean;
  hasClassesDex: boolean;
  dangerousPermissions: string[];
  uris: string[];
  suspiciousKeywords: string[];
  hasSuspiciousSignals: boolean;
  guardWarning?: string;
}

export type FraudPatternId =
  | 'edited_receipt'
  | 'ai_generated'
  | 'screen_recapture'
  | 'quishing_qris'
  | 'fake_official_doc'
  | 'stale_or_cropped'
  | 'overpayment_scam'
  | 'fake_cod_label'
  | 'fake_chat_testimonial'
  | 'file_spoofing';

export interface FraudAlert {
  id: FraudPatternId;
  title: string;
  severity: 'danger' | 'warning' | 'info';
  triggered: boolean;
  summary: string;
  actionTip: string;
}

export interface ReceiptDetails {
  bank: string;
  nominal: number;
  adminFee: number;
  total: number;
  declaredTotal?: number;
  timestampWib: string;
  referenceId: string;
  maskedAccount: string;
  recipientName?: string;
}

export interface AiProvenanceReport {
  detected: boolean;
  label: string | null;
  matchedSignals: string[];
  synthIdDetected: boolean;
  c2paDetected: boolean;
  iptcAiDetected: boolean;
  generatorDetected: string | null;
  checkedContainers: string[];
  note: string;
}

export interface ChatCompressionReport {
  isChatCompressed: boolean;
  chatApp: string | null;
  notice: string;
  actionAdvice: string;
}

export interface IntakeWarningReport {
  hasRtloSpoofing?: boolean;
  rtloWarning?: string;
  hasPolyglotSmuggling?: boolean;
  polyglotWarning?: string;
  isCamouflagedApk?: boolean;
}

export interface VerificationResult {
  id: string;
  mode: 'local';
  engineBadge: '100% Lokal Browser';
  verdict: VerdictType;
  verdictBadge: string;
  headline: string;
  summary: string;
  checkedAtWib: string;
  fileName: string;
  fileSizeLabel: string;
  sha256Short: string;
  imageUrl: string;
  elaImageUrl?: string;
  elaHotspotRatio?: number;
  isPdf?: boolean;
  isDocx?: boolean;
  isApk?: boolean;
  magicByteInfo?: MagicByteReport;
  exifReport?: ExifReport;
  aiProvenance?: AiProvenanceReport;
  chatCompression?: ChatCompressionReport;
  intakeWarnings?: IntakeWarningReport;
  qrisReport?: QrisReport;
  ocrReport?: OcrReport;
  pdfInspection?: PdfInspectionReport;
  docxInspection?: DocxInspectionReport;
  apkInspection?: ApkInspectionReport;
  imageDimensions?: { width: number; height: number };
  signals: CheckSignal[];
  fraudAlerts: FraudAlert[];
  receipt: ReceiptDetails;
  roiRegions: AnomalyRegion[];
  technicalEvidence?: TechnicalEvidence;
}
