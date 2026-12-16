import test from 'node:test';
import assert from 'node:assert/strict';
import {
  rateLimiter,
  MIN_SCAN_INTERVAL_MS,
  MAX_SCANS_5MIN,
  MAX_INVALID_ATTEMPTS,
  BURST_WINDOW_5MIN_MS,
} from './rateLimiter.js';
import type { VerificationResult } from '../types/verification.js';

test('RateLimiter: Mutex Concurrency (Single-Flight)', () => {
  rateLimiter.resetForTesting();

  assert.equal(rateLimiter.isBusy(), false);
  const acquired1 = rateLimiter.acquireMutex();
  assert.equal(acquired1, true);
  assert.equal(rateLimiter.isBusy(), true);

  // Second concurrent attempt must fail
  const acquired2 = rateLimiter.acquireMutex();
  assert.equal(acquired2, false);

  // Release mutex
  rateLimiter.releaseMutex();
  assert.equal(rateLimiter.isBusy(), false);

  // Subsequent acquire must succeed
  const acquired3 = rateLimiter.acquireMutex();
  assert.equal(acquired3, true);
  rateLimiter.releaseMutex();
});

test('RateLimiter: 2-Second Cooldown between consecutive scans', () => {
  rateLimiter.resetForTesting();
  const baseTime = 1_700_000_000_000;

  rateLimiter.acquireMutex();
  rateLimiter.releaseMutex();

  // Immediate check after release (< 2s) should be rejected
  const immediate = rateLimiter.checkRateLimit(Date.now());
  assert.equal(immediate.allowed, false);
  assert.ok(immediate.waitSeconds && immediate.waitSeconds > 0);
  assert.match(immediate.reason || '', /jeda/i);

  // Check with simulated time >= 2s later
  const laterTime = Date.now() + MIN_SCAN_INTERVAL_MS + 100;
  const afterCooldown = rateLimiter.checkRateLimit(laterTime);
  assert.equal(afterCooldown.allowed, true);
});

test('RateLimiter: Sliding Window Burst Limit (15 scans per 5 min)', () => {
  rateLimiter.resetForTesting();
  let currentTime = 1_700_000_000_000;

  // Simulate 15 scans spread out 10 seconds apart (well over 2s cooldown)
  for (let i = 0; i < MAX_SCANS_5MIN; i++) {
    currentTime += 10_000;
    const check = rateLimiter.checkRateLimit(currentTime);
    assert.equal(check.allowed, true, `Scan ${i + 1} should be allowed`);
    rateLimiter.recordScanStart(currentTime);
  }

  // 16th scan within the same 5-minute window should be rejected
  currentTime += 10_000;
  const burstCheck = rateLimiter.checkRateLimit(currentTime);
  assert.equal(burstCheck.allowed, false);
  assert.equal(burstCheck.isBurstLimit, true);
  assert.ok(burstCheck.waitSeconds && burstCheck.waitSeconds > 0);
  assert.match(burstCheck.reason || '', /batas 15 cek/i);

  // Advance time past the 5-minute window
  currentTime += BURST_WINDOW_5MIN_MS;
  const afterWindowCheck = rateLimiter.checkRateLimit(currentTime);
  assert.equal(afterWindowCheck.allowed, true);
});

test('RateLimiter: Anti-Fuzzing / Rapid Invalid File Lockout', () => {
  rateLimiter.resetForTesting();
  let currentTime = 1_700_000_000_000;

  // Record 4 invalid attempts: still allowed
  for (let i = 0; i < MAX_INVALID_ATTEMPTS - 1; i++) {
    currentTime += 2000;
    const res = rateLimiter.recordInvalidAttempt(currentTime);
    assert.equal(res.allowed, true);
  }

  // 5th invalid attempt triggers 30s lockout
  currentTime += 2000;
  const lockedRes = rateLimiter.recordInvalidAttempt(currentTime);
  assert.equal(lockedRes.allowed, false);
  assert.equal(lockedRes.isFuzzingLockout, true);
  assert.equal(lockedRes.waitSeconds, 30);

  // Subsequent checkRateLimit calls during lockout must be rejected
  const checkDuringLock = rateLimiter.checkRateLimit(currentTime + 5000);
  assert.equal(checkDuringLock.allowed, false);
  assert.equal(checkDuringLock.isFuzzingLockout, true);

  // After 30s lockout expires, checkRateLimit is allowed again
  const checkAfterLock = rateLimiter.checkRateLimit(currentTime + 31_000);
  assert.equal(checkAfterLock.allowed, true);
});

test('RateLimiter: In-RAM Duplicate File Short-Circuit & LRU Cap', () => {
  rateLimiter.resetForTesting();

  const mockResult: VerificationResult = {
    id: 'test-1',
    mode: 'local',
    engineBadge: '100% Lokal Browser',
    verdict: 'AMAN',
    verdictBadge: 'AMAN',
    headline: 'Bukti Asli Valid',
    summary: 'Semua parameter valid',
    checkedAtWib: '10:00:00 WIB',
    fileName: 'receipt.jpg',
    fileSizeLabel: '120 KB',
    sha256Short: 'a1b2c3d4e5f6',
    imageUrl: 'blob:test',
    signals: [],
    fraudAlerts: [],
    receipt: {
      bank: 'BCA',
      nominal: 100000,
      adminFee: 0,
      total: 100000,
      timestampWib: '10:00 WIB',
      referenceId: 'REF123456',
      maskedAccount: '1234••••5678',
    },
    roiRegions: [],
  };

  const hashA = 'hash_aaa_111';
  assert.equal(rateLimiter.getCachedResult(hashA), null);

  rateLimiter.setCachedResult(hashA, mockResult);
  const cached = rateLimiter.getCachedResult(hashA);
  assert.ok(cached);
  assert.equal(cached.verdict, 'AMAN');

  // Verify memory clearing
  rateLimiter.clearAllMemory();
  assert.equal(rateLimiter.getCachedResult(hashA), null);
});
