import type {
  ApkInspectionReport,
  DocxInspectionReport,
  FraudAlert,
  MagicByteReport,
  PdfInspectionReport,
  QrisReport,
} from '../types/verification';

export interface ScamRadarInput {
  hasEditorTrace: boolean;
  editorName?: string | null;
  hasAiTrace: boolean;
  aiName?: string | null;
  isRecapture: boolean;
  cameraLabel?: string | null;
  elaHotspotRatio?: number;
  qrisReport?: QrisReport;
  claimedBank?: string | null;
  pdfInspection?: PdfInspectionReport;
  docxInspection?: DocxInspectionReport;
  apkInspection?: ApkInspectionReport;
  magicByteInfo?: MagicByteReport;
  isPdf?: boolean;
  isDocx?: boolean;
  isApk?: boolean;
  fileName?: string;
  fileLastModifiedMs?: number;
  imageDimensions?: { width: number; height: number };
  arithmeticMismatch?: boolean;
  nominalAmount?: number;
  ocrSnippet?: string;
  nowMs?: number;
  hasTimelineAnomaly?: boolean;
  hasRgbPatchAnomaly?: boolean;
  hasBaselineAnomaly?: boolean;
  hasFftMoire?: boolean;
  hasTrailingEoiAnomaly?: boolean;
}

/**
 * Evaluates uploaded files against 10 common Indonesian digital & WhatsApp fraud patterns.
 */
export function evaluateScamRadar(input: ScamRadarInput): FraudAlert[] {
  const nowMs = input.nowMs ?? Date.now();
  const elaHot = (input.elaHotspotRatio ?? 0) >= 0.045;
  const editedTriggered = Boolean(
    input.hasEditorTrace ||
      input.arithmeticMismatch ||
      elaHot ||
      input.hasRgbPatchAnomaly ||
      input.hasBaselineAnomaly ||
      input.hasTrailingEoiAnomaly,
  );
  const recaptureTriggered = Boolean(input.isRecapture || input.hasFftMoire);

  const ageHours =
    typeof input.fileLastModifiedMs === 'number' && input.fileLastModifiedMs > 0
      ? (nowMs - input.fileLastModifiedMs) / (1000 * 60 * 60)
      : 0;

  const isCroppedAspect = Boolean(
    input.imageDimensions &&
      input.imageDimensions.height > 0 &&
      input.imageDimensions.width > 0 &&
      (input.imageDimensions.width / input.imageDimensions.height > 2.3 ||
        input.imageDimensions.height < 300),
  );
  const isAbnormalChatAspect = Boolean(
    input.imageDimensions &&
      input.imageDimensions.height > 0 &&
      input.imageDimensions.width > 0 &&
      input.imageDimensions.width / input.imageDimensions.height > 1.8 &&
      !input.isPdf &&
      !input.isDocx &&
      !input.isApk &&
      (input.imageDimensions.width < 520 || input.hasEditorTrace),
  );
  const staleOrCropped = Boolean(ageHours > 24 || isCroppedAspect || input.hasTimelineAnomaly);

  // Pattern 4: Quishing / QRIS Palsu / CRC-16 Tampering
  const qrisMismatch = Boolean(
    input.qrisReport?.kind === 'qris' &&
      input.qrisReport.amount &&
      input.nominalAmount &&
      input.qrisReport.amount !== input.nominalAmount,
  );
  const qrisCrcFailed = Boolean(
    input.qrisReport?.kind === 'qris' && input.qrisReport.crcValid === false,
  );
  const quishingTriggered = Boolean(
    input.qrisReport?.isSuspiciousUrl || qrisMismatch || qrisCrcFailed,
  );

  // Pattern 5: Surat Resmi Palsu PDF / DOCX / APK Berbahaya
  const combinedDocText = `${input.fileName ?? ''} ${input.pdfInspection?.textPreview ?? ''} ${input.docxInspection?.textPreview ?? ''}`.toLowerCase();
  const hasFakeOfficialKeywords =
    /(etle|tilang|coretax|pajak|blokir rekening|surat panggilan|kurir|paket\.apk|resi\.apk|undangan\.apk)/i.test(
      combinedDocText,
    );
  const fakeOfficialDocTriggered = Boolean(
    input.pdfInspection?.hasSuspiciousUri ||
      input.docxInspection?.hasSuspiciousSignals ||
      input.apkInspection?.hasSuspiciousSignals ||
      input.isApk ||
      ((input.isPdf || input.isDocx) && (input.hasEditorTrace || hasFakeOfficialKeywords)),
  );

  // Pattern 7: Overpayment Scam (elevated warning if high nominal + suspicious capture/edit)
  const highNominal = (input.nominalAmount ?? 0) >= 500000;
  const overpaymentElevated = highNominal && (editedTriggered || recaptureTriggered);

  // Pattern 8: Resi Ekspedisi / Label COD Palsu
  const isShippingDoc = /(resi|paket|jne|jnt|j&t|sicepat|anteraja|cod|pengiriman|waybill|awb)/i.test(
    `${input.fileName ?? ''} ${input.ocrSnippet ?? ''}`,
  );
  const fakeCodTriggered = Boolean(isShippingDoc && (elaHot || input.hasEditorTrace));

  // Pattern 9: Screenshot Chat / Testimoni Palsu
  const isChatLike = /(chat|testimoni|wa|whatsapp|ulasan|review)/i.test(
    `${input.fileName ?? ''} ${input.ocrSnippet ?? ''}`,
  );
  const fakeChatTriggered = Boolean(
    (isChatLike && (input.hasEditorTrace || elaHot || isAbnormalChatAspect)) ||
      (isAbnormalChatAspect && input.hasEditorTrace),
  );

  // Pattern 10: File Spoofing
  const fileSpoofingTriggered = Boolean(
    input.magicByteInfo && !input.magicByteInfo.extensionMatch,
  );

  return [
    {
      id: 'edited_receipt',
      title: '1. Struk Transfer / QRIS Editan',
      severity: editedTriggered ? 'danger' : 'info',
      triggered: editedTriggered,
      summary: editedTriggered
        ? `Terlihat tanda perubahan${input.editorName ? ` (${input.editorName})` : ''}${input.arithmeticMismatch ? ' dan angka nominal tidak cocok' : ''}${input.hasRgbPatchAnomaly ? ' serta tambalan warna di sekitar angka' : ''}${input.hasBaselineAnomaly ? ' serta posisi angka tampak bergeser' : ''}${elaHot ? ' serta perbedaan kualitas gambar di area angka' : ''}.`
        : 'Tidak ditemukan jejak aplikasi edit, tambalan warna di sekitar angka, maupun hitungan yang janggal.',
      actionTip:
        'Buka tab "Lihat Bagian Mencurigakan" pada gambar di samping, lalu pastikan uang sudah masuk di mutasi rekening kamu.',
    },
    {
      id: 'ai_generated',
      title: '2. Gambar Buatan AI (SynthID / C2PA / Generator AI)',
      severity: input.hasAiTrace ? 'danger' : 'info',
      triggered: input.hasAiTrace,
      summary: input.hasAiTrace
        ? `Terdeteksi tanda gambar buatan AI (${input.aiName ?? 'Google SynthID / C2PA'}). Gambar kemungkinan dibuat atau diubah oleh AI.`
        : 'Tidak ditemukan tanda pembuat AI (Google SynthID, C2PA, ChatGPT, Firefly, Midjourney, atau Stable Diffusion) di file ini.',
      actionTip:
        'Tolak bukti jika transaksi tidak muncul di mutasi resmi rekening kamu. Catatan: kompresi WhatsApp bisa menghapus label AI asli.',
    },
    {
      id: 'screen_recapture',
      title: '3. Modus Foto Layar HP Lain',
      severity: recaptureTriggered ? 'warning' : 'info',
      triggered: recaptureTriggered,
      summary: recaptureTriggered
        ? `Terlihat tanda foto layar${input.cameraLabel ? ` (${input.cameraLabel})` : ''}${input.hasFftMoire ? ' dan pola garis layar HP' : ''}. Penipu sering memotret layar editan di HP lain untuk menghilangkan bekas editan.`
        : 'Bukan foto ulang layar HP lain—gambar tampak seperti tangkapan layar langsung.',
      actionTip: 'Minta pengirim kirim screenshot asli langsung dari aplikasi bank atau cek mutasi rekening kamu.',
    },
    {
      id: 'quishing_qris',
      title: '4. Modus QRIS Palsu / Link QR Jebakan',
      severity: quishingTriggered ? 'danger' : 'info',
      triggered: quishingTriggered,
      summary: quishingTriggered
        ? input.qrisReport?.warning ??
          'Kode QRIS tidak cocok hitungannya atau mengarah ke link yang mencurigakan.'
        : input.qrisReport?.kind === 'qris'
          ? `Kode QRIS terbaca valid untuk penerima "${input.qrisReport.merchantName ?? '-'}" (${input.qrisReport.merchantCity ?? '-'}).`
          : 'Tidak ditemukan kode QR berbahaya atau link jebakan pada file ini.',
      actionTip:
        'Cocokkan nama penerima dan kota di hasil bacaan QRIS sebelum membayar atau menyerahkan barang.',
    },
    {
      id: 'fake_official_doc',
      title: '5. Dokumen / Aplikasi Jebakan (PDF / DOCX / APK)',
      severity: fakeOfficialDocTriggered ? 'danger' : 'info',
      triggered: fakeOfficialDocTriggered,
      summary: input.isApk
        ? `File aplikasi Android (.apk) terdeteksi${input.apkInspection?.dangerousPermissions.length ? ` dengan izin sensitif (${input.apkInspection.dangerousPermissions.slice(0, 3).join(', ')})` : ''}. Modus ini sering dipakai untuk mencuri OTP m-Banking.`
        : fakeOfficialDocTriggered
          ? 'Dokumen PDF/DOCX memuat link luar, dibuat aplikasi non-resmi (Canva/WPS/Word), atau berisi kata kunci modus surat palsu (ETLE/Coretax/Blokir).'
          : 'Tidak ditemukan dokumen surat palsu atau aplikasi Android (.apk) berbahaya.',
      actionTip:
        'Jangan pernah memasang file .apk atau klik link di dalam dokumen mencurigakan yang dikirim lewat WhatsApp.',
    },
    {
      id: 'stale_or_cropped',
      title: '6. Bukti Transfer Lama / Terpotong',
      severity: staleOrCropped ? 'warning' : 'info',
      triggered: staleOrCropped,
      summary: staleOrCropped
        ? `${ageHours > 24 ? 'Waktu file tercatat lebih dari 24 jam lalu' : 'Ukuran gambar tampak terpotong'}—tanggal transaksi atau nomor referensi berisiko sengaja disembunyikan.`
        : 'Usia file dan ukuran gambar terlihat wajar.',
      actionTip: 'Pastikan tanggal, jam WIB, dan nomor referensi terlihat utuh dalam satu gambar.',
    },
    {
      id: 'overpayment_scam',
      title: '7. Modus Kelebihan Transfer (Minta Kembalian)',
      severity: overpaymentElevated ? 'warning' : 'info',
      triggered: true,
      summary: overpaymentElevated
        ? 'Nominal besar disertai tanda edit/foto layar—waspada modus pembeli pura-pura salah transfer lalu mendesak minta kembalian.'
        : 'Waspadai pembeli yang mengaku kelebihan transfer lalu mendesak minta uang kembalian cepat-cepat.',
      actionTip:
        'Jangan pernah transfer balik selisih uang sebelum dana benar-benar masuk di mutasi resmi rekening kamu.',
    },
    {
      id: 'fake_cod_label',
      title: '8. Resi Paket / Label COD Palsu',
      severity: fakeCodTriggered ? 'danger' : 'info',
      triggered: fakeCodTriggered,
      summary: fakeCodTriggered
        ? 'Gambar resi/COD menunjukkan tanda bekas edit pada area nomor resi atau barcode.'
        : 'Tidak terlihat tanda editan pada label resi paket atau COD.',
      actionTip: 'Cek nomor resi langsung di situs atau aplikasi resmi ekspedisi.',
    },
    {
      id: 'fake_chat_testimonial',
      title: '9. Screenshot Chat / Testimoni Palsu',
      severity: fakeChatTriggered ? 'warning' : 'info',
      triggered: fakeChatTriggered,
      summary: fakeChatTriggered
        ? 'Tangkapan layar chat/testimoni memiliki ukuran tidak lazim atau ada jejak aplikasi edit.'
        : 'Tidak terlihat tanda editan pada tangkapan layar chat atau testimoni.',
      actionTip: 'Pastikan kebenaran transaksi langsung lewat kontak resmi atau riwayat akun toko kamu.',
    },
    {
      id: 'file_spoofing',
      title: '10. Nama File Palsu (Format Disamarkan)',
      severity: fileSpoofingTriggered ? 'danger' : 'info',
      triggered: fileSpoofingTriggered,
      summary: fileSpoofingTriggered
        ? input.magicByteInfo?.spoofWarning ??
          'Isi asli file tidak cocok dengan nama ekstensinya.'
        : 'Isi asli file cocok dengan nama ekstensi yang diunggah.',
      actionTip: 'Tolak file yang menyamarkan nama ekstensinya (misal aplikasi/PDF yang diubah namanya menjadi .jpg).',
    },
  ];
}
