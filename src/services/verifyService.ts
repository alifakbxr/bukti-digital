import { runForensicPipeline } from '../forensics/pipeline';
import type { VerificationResult } from '../types/verification';
import { createSealedImage } from '../utils/canvasForensics';

export type { SealResult } from '../utils/canvasForensics';
export { createSealedImage };

export async function verifyReceiptFile(
  file: File,
  onProgress?: (step: number) => void,
): Promise<VerificationResult> {
  return runForensicPipeline(file, onProgress);
}
