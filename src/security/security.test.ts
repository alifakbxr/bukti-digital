import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import {
  enforceImagePixelCeiling,
  inspectZipSafetyBeforeDecompress,
  MAX_APK_FILE_BYTES,
  MAX_IMAGE_DIMENSION,
  MAX_STANDARD_FILE_BYTES,
  MAX_ZIP_ENTRIES,
  validateFileResourceLimits,
  withStageTimeout,
} from './resourceGuard';
import {
  defangUrl,
  isSafeObjectKey,
  sanitizeUntrustedString,
  stripPrototypePollution,
} from './sanitizer';

test('sanitizer: sanitizeUntrustedString strips HTML delimiters, null bytes, and control chars', () => {
  const dirty = 'Canva\u0000\u0007 <script>alert(1)</script> \n\t Pro';
  const clean = sanitizeUntrustedString(dirty);
  assert.equal(clean, 'Canva scriptalert(1)/script Pro');
  assert.equal(clean.includes('<'), false);
  assert.equal(clean.includes('>'), false);
  assert.equal(clean.includes('\u0000'), false);
});

test('sanitizer: defangUrl neutralizes dangerous schemes and defangs http/https URLs idempotently', () => {
  assert.equal(defangUrl('https://bit.ly/undangan.apk'), 'hxxps://bit[.]ly/undangan[.]apk');
  assert.equal(defangUrl('http://evil.example.com/login'), 'hxxp://evil[.]example[.]com/login');
  assert.equal(defangUrl(defangUrl('https://bit.ly/test')), 'hxxps://bit[.]ly/test');

  const jsUrl = defangUrl('javascript:alert(document.cookie)');
  assert.match(jsUrl, /^\[BLOCKED-SCHEME\] javascript\[COLON\]/);
  assert.equal(defangUrl(jsUrl), jsUrl);

  const dataUrl = defangUrl('data:text/html,<script>alert(1)</script>');
  assert.match(dataUrl, /^\[BLOCKED-SCHEME\] data\[COLON\]/);
});

test('sanitizer: stripPrototypePollution removes __proto__, prototype, constructor and keeps safe fields', () => {
  assert.equal(isSafeObjectKey('__proto__'), false);
  assert.equal(isSafeObjectKey('constructor'), false);
  assert.equal(isSafeObjectKey('prototype'), false);
  assert.equal(isSafeObjectKey('Make'), true);

  const malicious = JSON.parse(
    '{"Make":"Apple","__proto__":{"polluted":true},"constructor":{"bad":1},"nested":{"prototype":"x","Software":"Canva<script>"}}',
  ) as Record<string, unknown>;

  const cleaned = stripPrototypePollution(malicious);
  assert.equal(cleaned.Make, 'Apple');
  assert.equal(Object.prototype.hasOwnProperty.call(cleaned, '__proto__'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cleaned, 'constructor'), false);
  assert.equal((cleaned.nested as Record<string, unknown>).Software, 'Canvascript');
  assert.equal(
    Object.prototype.hasOwnProperty.call(cleaned.nested as Record<string, unknown>, 'prototype'),
    false,
  );
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test('resourceGuard: validateFileResourceLimits enforces 20MB standard vs 35MB APK cap', () => {
  assert.equal(
    validateFileResourceLimits({ name: 'struk.png', type: 'image/png', size: MAX_STANDARD_FILE_BYTES })
      .valid,
    true,
  );
  assert.equal(
    validateFileResourceLimits({
      name: 'struk.png',
      type: 'image/png',
      size: MAX_STANDARD_FILE_BYTES + 1,
    }).valid,
    false,
  );

  const apk28mb = validateFileResourceLimits({
    name: 'undangan.apk',
    type: 'application/vnd.android.package-archive',
    size: 28 * 1024 * 1024,
  });
  assert.equal(apk28mb.valid, true);
  assert.equal(apk28mb.isApk, true);

  const apkTooLarge = validateFileResourceLimits({
    name: 'huge.apk',
    type: 'application/vnd.android.package-archive',
    size: MAX_APK_FILE_BYTES + 1,
  });
  assert.equal(apkTooLarge.valid, false);
});

test('resourceGuard: enforceImagePixelCeiling downscales oversized valid photos and rejects extreme decompression bombs', () => {
  const normal = enforceImagePixelCeiling(1080, 1920);
  assert.equal(normal.safe, true);
  assert.equal(normal.downscaled, false);

  const largePhonePhoto = enforceImagePixelCeiling(5000, 3000);
  assert.equal(largePhonePhoto.safe, true);
  assert.equal(largePhonePhoto.downscaled, true);
  assert.ok(largePhonePhoto.targetWidth <= MAX_IMAGE_DIMENSION);
  assert.ok(largePhonePhoto.totalPixels <= MAX_IMAGE_DIMENSION * MAX_IMAGE_DIMENSION);

  const bomb = enforceImagePixelCeiling(12000, 12000);
  assert.equal(bomb.safe, false);
  assert.ok(bomb.error);
});

test('resourceGuard: inspectZipSafetyBeforeDecompress aborts on >600 entries or >30MB declared uncompressed payload', async () => {
  const safeZip = new JSZip();
  safeZip.file('AndroidManifest.xml', 'manifest content');
  const buf = await safeZip.generateAsync({ type: 'uint8array' });
  const loadedSafe = await JSZip.loadAsync(buf);
  assert.equal(inspectZipSafetyBeforeDecompress(loadedSafe).safe, true);

  // Mock >600 entry count check
  const manyZip = new JSZip();
  for (let i = 0; i <= MAX_ZIP_ENTRIES; i++) {
    manyZip.file(`f_${i}.txt`, 'x');
  }
  const manyRes = inspectZipSafetyBeforeDecompress(manyZip);
  assert.equal(manyRes.safe, false);
  assert.match(manyRes.reason ?? '', /600/);

  // Mock Zip Bomb declared uncompressedSize > 30 MB
  const fakeBombZip = {
    files: {
      'payload.bin': {
        _data: { uncompressedSize: 35 * 1024 * 1024 },
      },
    },
  } as unknown as JSZip;
  const bombRes = inspectZipSafetyBeforeDecompress(fakeBombZip);
  assert.equal(bombRes.safe, false);
  assert.match(bombRes.reason ?? '', /Zip Bomb/i);
});

test('resourceGuard: withStageTimeout aborts stalled analyzers', async () => {
  let aborted = false;
  await assert.rejects(
    () =>
      withStageTimeout(
        'TestStage',
        (signal) =>
          new Promise<string>((resolve) => {
            signal.addEventListener('abort', () => {
              aborted = true;
            });
            setTimeout(() => resolve('late'), 500);
          }),
        30,
      ),
    /melebihi batas waktu/,
  );
  assert.equal(aborted, true);
});

import { inspectFileIntakeGuard } from './fileIntakeGuard';

test('fileIntakeGuard: blocks SVG/disguised SVG, detects camouflaged APK, strips RTLO, and catches >64KB polyglot trailing payloads', () => {
  // 1. Disguised SVG renamed to struk.png
  const svgBytes = new TextEncoder().encode('  <?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>');
  const svgIntake = inspectFileIntakeGuard(svgBytes, { name: 'struk_bca.png', type: 'image/png', size: svgBytes.length });
  assert.equal(svgIntake.svgInfo.isSvgOrXml, true);
  assert.equal(svgIntake.isSafeToParse, false);
  assert.match(svgIntake.svgInfo.title ?? '', /SVG/i);

  // 2. Camouflaged APK named undangan.jpg
  const fakeApkBytes = new Uint8Array([
    0x50, 0x4b, 0x03, 0x04,
    ...new Array(26).fill(0),
    ...new TextEncoder().encode('AndroidManifest.xml classes.dex'),
  ]);
  const apkIntake = inspectFileIntakeGuard(fakeApkBytes, { name: 'undangan.jpg', type: 'image/jpeg', size: fakeApkBytes.length });
  assert.equal(apkIntake.camouflagedApk.isCamouflagedApk, true);

  // 3. Unicode RTLO spoofing in filename
  const rtloIntake = inspectFileIntakeGuard(new Uint8Array([0xff, 0xd8, 0xff]), {
    name: 'bukti_\u202Egpj.exe',
    type: 'image/jpeg',
    size: 3,
  });
  assert.equal(rtloIntake.fileNameInfo.hasRtloSpoofing, true);
  assert.equal(rtloIntake.fileNameInfo.cleanName.includes('\u202E'), false);

  // 4. Polyglot >64 KB trailing payload after JPEG FF D9
  const polyJpeg = new Uint8Array(70 * 1024);
  polyJpeg[0] = 0xff;
  polyJpeg[1] = 0xd8;
  polyJpeg[100] = 0xff;
  polyJpeg[101] = 0xd9;
  const polyIntake = inspectFileIntakeGuard(polyJpeg, { name: 'foto.jpg', type: 'image/jpeg', size: polyJpeg.length }, 'JPEG');
  assert.equal(polyIntake.polyglotInfo.hasPolyglotSmuggling, true);
  assert.ok(polyIntake.polyglotInfo.trailingBytes > 64 * 1024);
});

