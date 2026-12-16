export type InstitutionCategory =
  | 'Bank Konvensional & Syariah'
  | 'Bank Digital'
  | 'E-Wallet & Rail Pembayaran';

export interface IndonesianInstitution {
  id: string;
  label: string;
  category: InstitutionCategory;
  keywords: string[];
}

export const INDONESIAN_INSTITUTIONS: IndonesianInstitution[] = [
  // Bank Konvensional & Syariah
  { id: 'bca', label: 'BCA (myBCA / BCA mobile)', category: 'Bank Konvensional & Syariah', keywords: ['bca', 'mybca', 'm-bca', 'bcamobile'] },
  { id: 'mandiri', label: "Bank Mandiri (Livin' by Mandiri)", category: 'Bank Konvensional & Syariah', keywords: ['mandiri', 'livin'] },
  { id: 'bri', label: 'BRI (BRImo)', category: 'Bank Konvensional & Syariah', keywords: ['bri', 'brimo'] },
  { id: 'bni', label: 'BNI (wondr by BNI / BNI Mobile)', category: 'Bank Konvensional & Syariah', keywords: ['bni', 'wondr'] },
  { id: 'bsi', label: 'BSI (BYOND by BSI)', category: 'Bank Konvensional & Syariah', keywords: ['bsi', 'byond', 'syariah indonesia'] },
  { id: 'btn', label: 'BTN (bale by BTN)', category: 'Bank Konvensional & Syariah', keywords: ['btn', 'bale'] },
  { id: 'cimb', label: 'CIMB Niaga (OCTO Mobile)', category: 'Bank Konvensional & Syariah', keywords: ['cimb', 'octo'] },
  { id: 'permata', label: 'Bank Permata (PermataME)', category: 'Bank Konvensional & Syariah', keywords: ['permata', 'permatame'] },
  { id: 'danamon', label: 'Bank Danamon (D-Bank PRO)', category: 'Bank Konvensional & Syariah', keywords: ['danamon', 'd-bank', 'dbank'] },
  { id: 'panin', label: 'Panin Bank', category: 'Bank Konvensional & Syariah', keywords: ['panin'] },
  { id: 'ocbc', label: 'OCBC (OCBC mobile)', category: 'Bank Konvensional & Syariah', keywords: ['ocbc', 'one mobile'] },
  { id: 'maybank', label: 'Maybank (M2U ID)', category: 'Bank Konvensional & Syariah', keywords: ['maybank', 'm2u'] },
  { id: 'mega', label: 'Bank Mega (M-Smile)', category: 'Bank Konvensional & Syariah', keywords: ['mega', 'm-smile', 'msmile'] },
  { id: 'sumut', label: 'Bank Sumut', category: 'Bank Konvensional & Syariah', keywords: ['sumut'] },
  { id: 'jatim', label: 'Bank Jatim', category: 'Bank Konvensional & Syariah', keywords: ['jatim'] },
  { id: 'jateng', label: 'Bank Jateng', category: 'Bank Konvensional & Syariah', keywords: ['jateng'] },
  { id: 'bjb', label: 'Bank BJB', category: 'Bank Konvensional & Syariah', keywords: ['bjb'] },
  { id: 'dki', label: 'Bank DKI (JakOne)', category: 'Bank Konvensional & Syariah', keywords: ['dki', 'jakone'] },

  // Bank Digital
  { id: 'seabank', label: 'SeaBank', category: 'Bank Digital', keywords: ['seabank'] },
  { id: 'jago', label: 'Bank Jago', category: 'Bank Digital', keywords: ['jago'] },
  { id: 'blu', label: 'blu by BCA Digital', category: 'Bank Digital', keywords: ['blu', 'bca digital'] },
  { id: 'jenius', label: 'Jenius (SMBC Indonesia)', category: 'Bank Digital', keywords: ['jenius', 'smbc', 'btpn'] },
  { id: 'neobank', label: 'Bank Neo Commerce (neobank)', category: 'Bank Digital', keywords: ['neo', 'neobank', 'bnc'] },
  { id: 'allo', label: 'Allo Bank', category: 'Bank Digital', keywords: ['allo'] },
  { id: 'krom', label: 'Krom Bank', category: 'Bank Digital', keywords: ['krom'] },
  { id: 'superbank', label: 'Superbank', category: 'Bank Digital', keywords: ['superbank'] },
  { id: 'linebank', label: 'Line Bank', category: 'Bank Digital', keywords: ['line bank', 'linebank'] },
  { id: 'hibank', label: 'Hibank', category: 'Bank Digital', keywords: ['hibank'] },

  // E-Wallet & Rail Pembayaran
  { id: 'gopay', label: 'GoPay', category: 'E-Wallet & Rail Pembayaran', keywords: ['gopay'] },
  { id: 'ovo', label: 'OVO', category: 'E-Wallet & Rail Pembayaran', keywords: ['ovo'] },
  { id: 'dana', label: 'DANA', category: 'E-Wallet & Rail Pembayaran', keywords: ['dana'] },
  { id: 'shopeepay', label: 'ShopeePay', category: 'E-Wallet & Rail Pembayaran', keywords: ['shopeepay', 'spay'] },
  { id: 'linkaja', label: 'LinkAja', category: 'E-Wallet & Rail Pembayaran', keywords: ['linkaja'] },
  { id: 'flip', label: 'Flip', category: 'E-Wallet & Rail Pembayaran', keywords: ['flip'] },
  { id: 'qris', label: 'QRIS', category: 'E-Wallet & Rail Pembayaran', keywords: ['qris'] },
  { id: 'bifast', label: 'BI-FAST', category: 'E-Wallet & Rail Pembayaran', keywords: ['bi-fast', 'bifast'] },
];

export const INSTITUTION_CATEGORIES: InstitutionCategory[] = [
  'Bank Konvensional & Syariah',
  'Bank Digital',
  'E-Wallet & Rail Pembayaran',
];

export function detectInstitutionFromText(text: string): string | null {
  const normalized = text.toLowerCase().replace(/[_.-]+/g, ' ');
  const candidates: Array<{ label: string; kw: string }> = [];
  for (const inst of INDONESIAN_INSTITUTIONS) {
    for (const kw of inst.keywords) {
      candidates.push({ label: inst.label, kw });
    }
  }
  candidates.sort((a, b) => b.kw.length - a.kw.length);

  for (const { label, kw } of candidates) {
    const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, 'i');
    if (regex.test(normalized)) {
      return label;
    }
  }
  return null;
}
