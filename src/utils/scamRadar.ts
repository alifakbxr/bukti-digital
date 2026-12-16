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
        ? `Terindikasi manipulasi${input.editorName ? ` (${input.editorName})` : ''}${input.arithmeticMismatch ? ' dan selisih hitungan nominal' : ''}${input.hasRgbPatchAnomaly ? ' serta tambalan RGB pada angka' : ''}${input.hasBaselineAnomaly ? ' serta baseline teks miring' : ''}${elaHot ? ' serta anomali kompresi piksel ELA' : ''}.`
        : 'Tidak ditemukan jejak pengolah grafis, tambalan piksel RGB, anomali ELA tinggi, maupun selisih hitungan.',
      actionTip:
        'Periksa "Sorotan Piksel (ELA)" di area angka nominal, lalu pastikan saldo benar-benar masuk di m-Banking.',
    },
    {
      id: 'ai_generated',
      title: '2. Manipulasi Generatif AI',
      severity: input.hasAiTrace ? 'danger' : 'info',
      triggered: input.hasAiTrace,
      summary: input.hasAiTrace
        ? `Terdeteksi metadata AI (${input.aiName ?? 'C2PA / SynthID'}). Gambar kemungkinan dibuat atau diubah dengan AI.`
        : 'Tidak ditemukan provenance AI (C2PA, SynthID, Firefly, Midjourney, atau DALL-E).',
      actionTip: 'Tolak bukti jika transaksi tidak muncul di mutasi resmi rekening penerima.',
    },
    {
      id: 'screen_recapture',
      title: '3. Modus Foto Layar HP Lain (Recapture)',
      severity: recaptureTriggered ? 'warning' : 'info',
      triggered: recaptureTriggered,
      summary: recaptureTriggered
        ? `Terdeteksi sinyal foto layar${input.cameraLabel ? ` (${input.cameraLabel})` : ''}${input.hasFftMoire ? ' dan pola kisi moiré FFT 2D' : ''}. Pelaku sering memotret layar editan di HP lain untuk menghapus jejak aplikasi edit.`
        : 'Tidak ada tanda EXIF kamera fisik maupun pola moiré layar perangkat lain.',
      actionTip: 'Minta screenshot langsung dari aplikasi bank atau cek mutasi rekening Anda.',
    },
    {
      id: 'quishing_qris',
      title: '4. Modus Quishing / QRIS Palsu',
      severity: quishingTriggered ? 'danger' : 'info',
      triggered: quishingTriggered,
      summary: quishingTriggered
        ? input.qrisReport?.warning ??
          'Data QRIS (Tag 54/59/CRC-16) tidak cocok dengan klaim nominal atau mengarah ke tautan mencurigakan.'
        : input.qrisReport?.kind === 'qris'
          ? `QRIS terdekode valid (CRC-16 OK) untuk merchant "${input.qrisReport.merchantName ?? '-'}" (${input.qrisReport.merchantCity ?? '-'}).`
          : 'Tidak ditemukan QR Code berbahaya / tautan quishing pada berkas.',
      actionTip:
        'Cocokkan nama merchant, kota, dan validitas CRC-16 di hasil dekode QRIS sebelum memindai atau mengirim pembayaran.',
    },
    {
      id: 'fake_official_doc',
      title: '5. Surat Resmi Palsu (PDF / DOCX / APK)',
      severity: fakeOfficialDocTriggered ? 'danger' : 'info',
      triggered: fakeOfficialDocTriggered,
      summary: input.isApk
        ? `File aplikasi Android (.apk) terdeteksi${input.apkInspection?.dangerousPermissions.length ? ` dengan izin sensitif (${input.apkInspection.dangerousPermissions.slice(0, 3).join(', ')})` : ''}. Sangat sering dipakai untuk mencuri OTP m-Banking.`
        : fakeOfficialDocTriggered
          ? 'Dokumen PDF/DOCX memuat tautan eksternal, pembuat non-institusi (Canva/WPS/Word), atau kata kunci modus surat palsu (ETLE/Coretax/Blokir).'
          : 'Tidak ditemukan dokumen surat palsu PDF/DOCX atau berkas APK berbahaya.',
      actionTip:
        'Jangan pernah memasang file .apk atau mengeklik tautan dari dokumen mencurigakan yang dikirim lewat WhatsApp.',
    },
    {
      id: 'stale_or_cropped',
      title: '6. Bukti Transfer Daur Ulang / Terpotong',
      severity: staleOrCropped ? 'warning' : 'info',
      triggered: staleOrCropped,
      summary: staleOrCropped
        ? `${ageHours > 24 ? 'Waktu berkas tercatat lebih dari 24 jam lalu' : 'Ukuran/rasio gambar tampak terpotong'}—tanggal transaksi atau No. Referensi berisiko sengaja disembunyikan.`
        : 'Usia berkas dan proporsi gambar wajar.',
      actionTip: 'Pastikan tanggal, jam WIB, dan ID Referensi terlihat utuh dalam satu tangkapan.',
    },
    {
      id: 'overpayment_scam',
      title: '7. Modus Kelebihan Transfer (Overpayment)',
      severity: overpaymentElevated ? 'warning' : 'info',
      triggered: true,
      summary: overpaymentElevated
        ? 'Nominal besar disertai sinyal edit/recapture—waspada modus pembeli pura-pura salah transfer lalu mendesak refund.'
        : 'Waspadai pembeli yang mengaku kelebihan transfer lalu meminta uang kembalian segera.',
      actionTip:
        'Jangan transfer balik selisih sebelum dana benar-benar masuk dan settled di mutasi resmi rekening Anda.',
    },
    {
      id: 'fake_cod_label',
      title: '8. Resi Ekspedisi / Label COD Palsu',
      severity: fakeCodTriggered ? 'danger' : 'info',
      triggered: fakeCodTriggered,
      summary: fakeCodTriggered
        ? 'Berkas resi/COD menunjukkan jejak editor atau hotspot piksel ELA pada area nomor resi/barcode.'
        : 'Tidak terdeteksi anomali pada label resi ekspedisi atau COD.',
      actionTip: 'Cek nomor resi langsung di situs atau aplikasi resmi ekspedisi.',
    },
    {
      id: 'fake_chat_testimonial',
      title: '9. Screenshot Chat / Testimoni Palsu',
      severity: fakeChatTriggered ? 'warning' : 'info',
      triggered: fakeChatTriggered,
      summary: fakeChatTriggered
        ? 'Tangkapan layar chat/testimoni memiliki rasio tidak lazim atau jejak aplikasi pengolah grafis.'
        : 'Tidak terindikasi manipulasi tangkapan layar chat atau testimoni.',
      actionTip: 'Verifikasi langsung lewat kontak resmi atau riwayat transaksi akun toko.',
    },
    {
      id: 'file_spoofing',
      title: '10. Ekstensi File Palsu (File Spoofing)',
      severity: fileSpoofingTriggered ? 'danger' : 'info',
      triggered: fileSpoofingTriggered,
      summary: fileSpoofingTriggered
        ? input.magicByteInfo?.spoofWarning ??
          'Isi biner file tidak cocok dengan nama ekstensinya.'
        : 'Header biner asli berkas cocok dengan ekstensi file yang diunggah.',
      actionTip: 'Tolak file yang menyamarkan ekstensi (misal file PDF/aplikasi yang diubah namanya menjadi .jpg).',
    },
  ];
}
