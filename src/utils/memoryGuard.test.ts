import test from 'node:test';
import assert from 'node:assert/strict';
import type { VerificationResult } from '../types/verification';
import {
  enforceZeroStoragePolicy,
  getActiveTrackedObjectUrlCount,
  revokeAllTrackedObjectUrls,
  revokeObjectUrlSafely,
  trackObjectUrl,
  wipeVerificationResultMemory,
  zeroizeBuffer,
} from './memoryGuard';

function createMockStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, String(value));
    },
  };
}

test('trackObjectUrl and revokeObjectUrlSafely manage blob URLs with zero leaks', () => {
  revokeAllTrackedObjectUrls();
  trackObjectUrl('blob:https://localhost/1111');
  trackObjectUrl('blob:https://localhost/2222');
  trackObjectUrl('data:image/png;base64,AAAA'); // ignored because not blob:
  assert.equal(getActiveTrackedObjectUrlCount(), 2);

  revokeObjectUrlSafely('blob:https://localhost/1111');
  assert.equal(getActiveTrackedObjectUrlCount(), 1);

  const cleared = revokeAllTrackedObjectUrls();
  assert.equal(cleared, 1);
  assert.equal(getActiveTrackedObjectUrlCount(), 0);
});

test('zeroizeBuffer overwrites raw Uint8Array and ArrayBuffer contents in RAM with zeros', () => {
  const u8 = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x12, 0x34]);
  zeroizeBuffer(u8);
  assert.deepEqual(Array.from(u8), [0, 0, 0, 0, 0, 0]);

  const ab = new ArrayBuffer(4);
  new Uint8Array(ab).set([9, 8, 7, 6]);
  zeroizeBuffer(ab);
  assert.deepEqual(Array.from(new Uint8Array(ab)), [0, 0, 0, 0]);
});

test('wipeVerificationResultMemory clears all preview URLs, OCR snippets, APK fields, and financial fields', () => {
  const sample: VerificationResult = {
    id: 'res-1',
    mode: 'local',
    engineBadge: '100% Lokal Browser',
    verdict: 'AMAN',
    verdictBadge: 'AMAN',
    headline: 'Bukti asli',
    summary: 'Ringkasan aman',
    checkedAtWib: '16 Des 2026, 13:00 WIB',
    fileName: 'rahasia_transfer.png',
    fileSizeLabel: '120 KB',
    sha256Short: 'AABBCCDD',
    imageUrl: 'data:image/png;base64,SENSITIVE',
    elaImageUrl: 'data:image/png;base64,ELA',
    ocrReport: {
      status: 'matched',
      snippet: 'BCA Rp 150.000 Rekening 5420123491',
      referenceId: 'TRX-991',
      maskedAccount: '5420••••91',
    },
    qrisReport: {
      rawPayload: '000201010212...',
      kind: 'qris',
      isSuspiciousUrl: false,
    },
    pdfInspection: {
      uris: ['hxxps://example[.]com/a'],
      hasSuspiciousUri: true,
      textPreview: 'Isi PDF sensitif',
    },
    apkInspection: {
      entryCount: 12,
      hasAndroidManifest: true,
      hasClassesDex: true,
      dangerousPermissions: ['READ_SMS'],
      uris: ['hxxps://evil[.]example/bot'],
      suspiciousKeywords: ['Pencurian OTP / SMS'],
      hasSuspiciousSignals: true,
    },
    signals: [],
    fraudAlerts: [],
    roiRegions: [],
    receipt: {
      bank: 'BCA',
      nominal: 150000,
      adminFee: 0,
      total: 150000,
      timestampWib: '16 Des 2026',
      referenceId: 'TRX-991',
      maskedAccount: '5420••••91',
      recipientName: 'TOKO ABC',
    },
  };

  wipeVerificationResultMemory(sample);

  assert.equal(sample.imageUrl, '');
  assert.equal(sample.elaImageUrl, undefined);
  assert.equal(sample.fileName, '');
  assert.equal(sample.ocrReport?.snippet, undefined);
  assert.equal(sample.qrisReport?.rawPayload, '');
  assert.equal(sample.pdfInspection?.uris.length, 0);
  assert.equal(sample.apkInspection?.dangerousPermissions.length, 0);
  assert.equal(sample.apkInspection?.uris.length, 0);
  assert.equal(sample.receipt.maskedAccount, '');
  assert.equal(sample.receipt.recipientName, undefined);
});

test('enforceZeroStoragePolicy clears BOTH localStorage and sessionStorage completely (0 keys)', () => {
  const local = createMockStorage({
    bukti_digital_quota_v1: '{"date":"2026-12-16","used":2}',
    rogue_history_key: '[{"bank":"BCA"}]',
  });
  const session = createMockStorage({
    temp_receipt_cache: 'base64...',
  });

  const audit = enforceZeroStoragePolicy({ local, session });

  assert.equal(audit.compliant, true);
  assert.equal(audit.sessionStorageCount, 0);
  assert.deepEqual(audit.localStorageKeys, []);
  assert.equal(local.length, 0);
  assert.equal(session.length, 0);
});
