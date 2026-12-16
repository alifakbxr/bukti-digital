import type { VerificationResult } from '../types/verification';

export const MIN_SCAN_INTERVAL_MS = 2000; // 2 seconds between scans
export const BURST_WINDOW_5MIN_MS = 5 * 60 * 1000; // 5 minutes
export const MAX_SCANS_5MIN = 15;
export const BURST_WINDOW_1HOUR_MS = 60 * 60 * 1000; // 1 hour
export const MAX_SCANS_1HOUR = 60;

export const MAX_INVALID_ATTEMPTS = 5;
export const INVALID_ATTEMPT_WINDOW_MS = 60 * 1000; // 1 minute
export const INVALID_LOCKOUT_MS = 30 * 1000; // 30 seconds

export interface RateLimitCheckResult {
  allowed: boolean;
  waitSeconds?: number;
  reason?: string;
  isBurstLimit?: boolean;
  isFuzzingLockout?: boolean;
}

class ForensicRateLimiter {
  private isScanning: boolean = false;
  private lastScanCompletedAt: number = 0;
  // Strict anonymous timestamps only (zero PII, zero filenames, zero hashes)
  private scanTimestamps: number[] = [];
  private invalidAttemptTimestamps: number[] = [];
  private invalidLockoutUntil: number = 0;

  // Ephemeral in-RAM duplicate cache: SHA256 -> VerificationResult (cleared on wipe/reset)
  private ramDuplicateCache: Map<string, VerificationResult> = new Map();

  /**
   * Concurrency Mutex: ensures only one scan pipeline can execute concurrently.
   */
  public isBusy(): boolean {
    return this.isScanning;
  }

  public acquireMutex(): boolean {
    if (this.isScanning) {
      return false;
    }
    this.isScanning = true;
    return true;
  }

  public releaseMutex(): void {
    this.isScanning = false;
    this.lastScanCompletedAt = Date.now();
  }

  /**
   * Checks sliding-window burst limits and anti-fuzzing lockout.
   */
  public checkRateLimit(now: number = Date.now()): RateLimitCheckResult {
    // 1. Anti-fuzzing / Rapid invalid file lockout
    if (this.invalidLockoutUntil > now) {
      const waitSeconds = Math.max(1, Math.ceil((this.invalidLockoutUntil - now) / 1000));
      return {
        allowed: false,
        waitSeconds,
        isFuzzingLockout: true,
        reason: `Terlalu banyak berkas tidak valid berturut-turut. Mohon tunggu ${waitSeconds} detik demi keamanan sistem.`,
      };
    }

    // 2. Minimum interval between consecutive scans (2 seconds cooldown)
    if (this.lastScanCompletedAt > 0) {
      const elapsed = now - this.lastScanCompletedAt;
      if (elapsed < MIN_SCAN_INTERVAL_MS) {
        const waitSeconds = Math.max(1, Math.ceil((MIN_SCAN_INTERVAL_MS - elapsed) / 1000));
        return {
          allowed: false,
          waitSeconds,
          reason: `Pemeriksaan selesai beberapa saat lalu. Mohon jeda ${waitSeconds} detik sebelum memindai berkas berikutnya.`,
        };
      }
    }

    // Prune old timestamps
    const cutoff1Hour = now - BURST_WINDOW_1HOUR_MS;
    this.scanTimestamps = this.scanTimestamps.filter((ts) => ts > cutoff1Hour);

    // 3. Sliding window: 15 scans per 5 minutes
    const cutoff5Min = now - BURST_WINDOW_5MIN_MS;
    const scansIn5Min = this.scanTimestamps.filter((ts) => ts > cutoff5Min).length;
    if (scansIn5Min >= MAX_SCANS_5MIN) {
      const oldestIn5Min = this.scanTimestamps.find((ts) => ts > cutoff5Min) ?? now;
      const waitSeconds = Math.max(
        1,
        Math.ceil((oldestIn5Min + BURST_WINDOW_5MIN_MS - now) / 1000),
      );
      return {
        allowed: false,
        waitSeconds,
        isBurstLimit: true,
        reason: `Aktivitas terlalu cepat terdeteksi (batas ${MAX_SCANS_5MIN} cek per 5 menit). Mohon tunggu ${waitSeconds} detik sebelum memindai file berikutnya.`,
      };
    }

    // 4. Sliding window: 60 scans per hour
    if (this.scanTimestamps.length >= MAX_SCANS_1HOUR) {
      const oldest = this.scanTimestamps[0] ?? now;
      const waitSeconds = Math.max(1, Math.ceil((oldest + BURST_WINDOW_1HOUR_MS - now) / 1000));
      return {
        allowed: false,
        waitSeconds,
        isBurstLimit: true,
        reason: `Batas wajar per jam tercapai (${MAX_SCANS_1HOUR} cek/jam). Mohon tunggu ${waitSeconds} detik sebelum melanjutkan.`,
      };
    }

    return { allowed: true };
  }

  /**
   * Records a successful scan start in sliding window and resets invalid attempt streak.
   */
  public recordScanStart(now: number = Date.now()): void {
    this.scanTimestamps.push(now);
    this.invalidAttemptTimestamps = [];
  }

  /**
   * Records an invalid, corrupted, or oversized file attempt (DoS/fuzzing pattern).
   */
  public recordInvalidAttempt(now: number = Date.now()): RateLimitCheckResult {
    const cutoff = now - INVALID_ATTEMPT_WINDOW_MS;
    this.invalidAttemptTimestamps = this.invalidAttemptTimestamps.filter((ts) => ts > cutoff);
    this.invalidAttemptTimestamps.push(now);

    if (this.invalidAttemptTimestamps.length >= MAX_INVALID_ATTEMPTS) {
      this.invalidLockoutUntil = now + INVALID_LOCKOUT_MS;
      const waitSeconds = Math.round(INVALID_LOCKOUT_MS / 1000);
      return {
        allowed: false,
        waitSeconds,
        isFuzzingLockout: true,
        reason: `Terdeteksi ${MAX_INVALID_ATTEMPTS} file tidak valid dalam 1 menit. Sistem dijeda ${waitSeconds} detik untuk mencegah gangguan sumber daya.`,
      };
    }

    return { allowed: true };
  }

  /**
   * In-RAM duplicate short-circuit:
   * Returns prior VerificationResult if the exact same file SHA-256 was analyzed in this session.
   */
  public getCachedResult(sha256: string): VerificationResult | null {
    if (!sha256) return null;
    return this.ramDuplicateCache.get(sha256) ?? null;
  }

  public setCachedResult(sha256: string, result: VerificationResult): void {
    if (!sha256 || !result) return;
    // Cap memory cache to max 5 items in RAM
    if (this.ramDuplicateCache.size >= 5) {
      const firstKey = this.ramDuplicateCache.keys().next().value;
      if (firstKey) this.ramDuplicateCache.delete(firstKey);
    }
    this.ramDuplicateCache.set(sha256, result);
  }

  /**
   * Completely clears volatile memory cache and lockouts (e.g. on user memory wipe).
   */
  public clearAllMemory(): void {
    this.ramDuplicateCache.clear();
    this.isScanning = false;
    this.invalidAttemptTimestamps = [];
    this.invalidLockoutUntil = 0;
  }

  /**
   * Helper for tests to simulate timestamps without waiting real time.
   */
  public resetForTesting(): void {
    this.isScanning = false;
    this.lastScanCompletedAt = 0;
    this.scanTimestamps = [];
    this.invalidAttemptTimestamps = [];
    this.invalidLockoutUntil = 0;
    this.ramDuplicateCache.clear();
  }
}

export const rateLimiter = new ForensicRateLimiter();
