import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildWhatsAppSummary,
  formatRupiah,
  inspectImageBytesAndMetadata,
  maskAccountNumber,
  validateUploadFile,
} from './forensicHelpers';
import type { VerificationResult } from '../types/verification';

test('maskAccountNumber masks 9 to 20 digit sequences while keeping head and tail', () => {
  assert.equal(maskAccountNumber('5420123491'), '5420••••91');
  assert.equal(maskAccountNumber('1234567890123456'), '1234••••56');
  assert.equal(maskAccountNumber('BCA 5420123491 a.n. Toko'), 'BCA 5420••••91 a.n. Toko');
  assert.equal(maskAccountNumber('12345'), '12345');
});

test('formatRupiah formats Indonesian currency without decimals', () => {
  assert.equal(formatRupiah(150000), 'Rp 150.000');
  assert.equal(formatRupiah(0), 'Rp 0');
  assert.equal(formatRupiah(600000), 'Rp 600.000');
});

test('validateUploadFile accepts JPG/PNG/WebP/PDF/DOCX <= 20 MB and APK <= 35 MB, rejecting oversized or invalid types', () => {
  assert.deepEqual(
    validateUploadFile({ name: 'bukti.png', type: 'image/png', size: 1024 * 500 }),
    { valid: true, isPdf: false, isDocx: false, isApk: false },
  );
  assert.deepEqual(
    validateUploadFile({ name: 'mutasi.pdf', type: 'application/pdf', size: 1024 * 1024 }),
    { valid: true, isPdf: true, isDocx: false, isApk: false },
  );
  assert.deepEqual(
    validateUploadFile({
      name: 'surat.docx',
      type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      size: 1024 * 200,
    }),
    { valid: true, isPdf: false, isDocx: true, isApk: false },
  );
  assert.deepEqual(
    validateUploadFile({
      name: 'undangan.apk',
      type: 'application/vnd.android.package-archive',
      size: 25 * 1024 * 1024,
    }),
    { valid: true, isPdf: false, isDocx: false, isApk: true },
  );
  const badType = validateUploadFile({ name: 'script.exe', type: 'application/x-msdownload', size: 100 });
  assert.equal(badType.valid, false);
  const tooBig = validateUploadFile({ name: 'huge.jpg', type: 'image/jpeg', size: 21 * 1024 * 1024 });
  assert.equal(tooBig.valid, false);
});

test('inspectImageBytesAndMetadata detects editor traces and camera EXIF accurately', () => {
  const encoder = new TextEncoder();
  const canvaBytes = encoder.encode('PNG....tEXtSoftware\0Canva\0....');
  const canvaReport = inspectImageBytesAndMetadata(canvaBytes, 'transfer.png');
  assert.equal(canvaReport.detectedEditor, 'Canva');
  assert.equal(canvaReport.signals.find((s) => s.id === 'editor_trace')?.status, 'danger');

  const exifBytes = encoder.encode('JFIF...Exif..Apple iPhone 15 FNumber ExposureTime');
  const exifReport = inspectImageBytesAndMetadata(exifBytes, 'photo.jpg');
  assert.equal(exifReport.detectedCameraDevice, 'Kamera iPhone');
  assert.equal(exifReport.signals.find((s) => s.id === 'capture_source')?.status, 'warning');

  const cleanBytes = encoder.encode('PNG....IHDR....IDAT....IEND');
  const cleanReport = inspectImageBytesAndMetadata(cleanBytes, 'screenshot_bca.png');
  assert.equal(cleanReport.detectedEditor, null);
  assert.equal(cleanReport.detectedCameraDevice, null);
  assert.equal(cleanReport.signals.find((s) => s.id === 'editor_trace')?.status, 'clean');
});

test('buildWhatsAppSummary produces masked, readable WhatsApp text', () => {
  const sample: VerificationResult = {
    id: 'test-1',
    mode: 'local',
    engineBadge: '100% Lokal Browser',
    verdict: 'TERDETEKSI_EDITAN',
    verdictBadge: 'TERDETEKSI EDITAN / AI',
    headline: 'Nominal diduga diubah',
    summary: 'Terdeteksi jejak Canva dan selisih angka.',
    checkedAtWib: '15 Des 2026, 21:40 WIB',
    fileName: 'bukti.png',
    fileSizeLabel: '120 KB',
    sha256Short: 'A1B2C3D4',
    imageUrl: '',
    signals: [],
    fraudAlerts: [],
    roiRegions: [],
    receipt: {
      bank: 'BCA',
      nominal: 60000,
      adminFee: 0,
      total: 600000,
      timestampWib: '15 Des 2026, 20:15 WIB',
      referenceId: 'TRX-882910',
      maskedAccount: '5420123491',
    },
  };
  const text = buildWhatsAppSummary(sample);
  assert.match(text, /5420••••91/);
  assert.doesNotMatch(text, /5420123491/);
  assert.match(text, /Rp 600\.000/);
  assert.match(text, /SHA256-A1B2C3D4/);
});
