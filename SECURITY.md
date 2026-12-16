# Kebijakan Keamanan & Anti-Abuse (Security Policy)

Dokumen ini menjelaskan arsitektur keamanan, perlindungan anti-penyalahgunaan (anti-abuse), mitigasi resource exhaustion (DoS/Zip Bomb/Pixel Bomb), serta prosedur pelaporan kerentanan untuk aplikasi **Bukti Digital**.

---

## 1. Arsitektur Privasi & Zero-Storage (RAM-Only)

Aplikasi **Bukti Digital** beroperasi **100% di sisi peramban klien (Client-Side Only)** tanpa server backend penyimpan data finansial atau gambar pengguna.

- **Zero Storage Persistence:**
  - Tidak ada data yang ditulis ke `localStorage`, `sessionStorage`, `IndexedDB`, atau Web Cookies.
  - Nilai `localStorage.length` dan `sessionStorage.length` dipastikan tetap `0` selama pemakaian.
- **Siklus Hidup Memori (RAM-Only):**
  - File diproses langsung melalui `ArrayBuffer` dan `HTMLCanvasElement` sementara di memori peramban.
  - Setiap `URL.createObjectURL(file)` segera dicabut (`URL.revokeObjectURL`) di dalam handler `onload` dan `onerror`.
  - Tombol **"Hapus dari Memori"** membersihkan seluruh cache RAM, menghentikan Web Worker, dan menghapus buffer aktif seketika.

---

## 2. Sistem Proteksi Multi-Layer & Rate Limiting Klien

Untuk mencegah serangan DoS lokal, loop pengunggahan otomatis, CPU exhaustion, dan fuzzing berkas rusak, diimplementasikan mesin `ForensicRateLimiter`:

| Layer Proteksi | Aturan / Ambang Batas | Tindakan Sistem |
| :--- | :--- | :--- |
| **Concurrency Mutex** | `concurrency = 1` | Memastikan hanya 1 pipeline forensik yang berjalan secara bersamaan; dropzone dan input dinonaktifkan saat pemindaian aktif. |
| **Jeda Minimum (Cooldown)** | 2 detik antar pemindaian | Mencegah burst click / perulangan pengunggahan instan. |
| **Batas Sliding Window 5 Menit** | Maksimal 15 pemindaian / 5 menit | Menampilkan banner peringatan dan hitung mundur sisa detik. |
| **Batas Sliding Window 1 Jam** | Maksimal 60 pemindaian / 1 jam | Menahan permintaan berlebih hingga jendela waktu bergeser. |
| **In-RAM Duplicate Short-Circuit** | Hash SHA-256 berkas sama | Mengembalikan hasil analisis dari RAM tanpa membebani ulang CPU/OCR/FFT. |
| **Anti-Fuzzing / Invalid File Lock** | 5 berkas tidak valid/korup dalam 1 menit | Mengunci input selama 30 detik untuk menetralkan spamming berkas rusak. |
| **Worker Lifecycle & Timeout** | Timeout 8 detik per analisis | Menghentikan paksa (`worker.terminate()`) jika proses OCR/PDF/APK melampaui batas waktu. |

---

## 3. Pertahanan Terhadap Vektor Serangan Spesifik

### A. Pre-Decompression Zip Bomb & Path Traversal (DOCX & APK)
- Memeriksa direktori pusat (Central Directory) berkas ZIP sebelum memanggil ekstraksi.
- Batas keamanan ketat:
  - Total ukuran berkas terkompresi $\le 30\text{ MB}$.
  - Total jumlah entri berkas $\le 600$ entri.
  - Rasio kompresi maksimal $\le 100\times$.
  - Anggaran kumulatif ekstraksi byte dipantau secara real-time (`safeReadZipEntryBytes`).
  - Validasi path sanitasi untuk menggagalkan Zip-Slip (`../`, absolute path, null bytes).

### B. Pixel Bomb & Canvas Allocation Exhaustion
- Setiap gambar diperiksa resolusinya sebelum dialokasikan ke `HTMLCanvasElement` untuk analisis ELA, 2D FFT, atau QRIS:
  $$\text{Pixel Count} = \text{naturalWidth} \times \text{naturalHeight} \le 16.777.216 \text{ piksel } (4096 \times 4096)$$
- Gambar yang melebihi batas ini ditolak seketika (`strictCeiling: true`) sebelum memicu alokasi memori berlebih pada GPU/RAM peramban.

### C. Zero XSS & Sanitasi Teks Eksternal
- Teks yang diekstrak dari PDF, DOCX, APK, dan QR code disanitasi secara ketat:
  - Karakter kontrol dan tag HTML dinetralisir.
  - Seluruh tautan/URL dinonaktifkan secara otomatis (*defanged*) menjadi format tidak dapat diklik (misal: `hxxps://contoh[.]com`).
  - Tidak ada penggunaan `dangerouslySetInnerHTML`, `innerHTML`, `eval()`, atau `new Function()`.
- Objek metadata dibersihkan dari potensi Prototype Pollution (`__proto__`, `constructor`, `prototype`).

---

## 4. Rekomendasi Konfigurasi Edge & Hosting (WAF / CDN)

Untuk penyedia infrastruktur statis (Cloudflare, Vercel, Netlify):

1. **Cloudflare WAF / Rate Limiting Rule:**
   - Rekomendasi batas: **60 requests per 10 detik per IP**.
   - Aksi: *Managed Challenge* atau *Block (HTTP 429)*.
2. **Security Headers (Telah terkonfigurasi di `public/_headers` dan `vercel.json`):**
   - `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; worker-src 'self' blob:; connect-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';`
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `Cross-Origin-Opener-Policy: same-origin`
   - `Cross-Origin-Resource-Policy: same-origin`
   - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`
   - `Cache-Control: public, max-age=31536000, immutable` (untuk direktori `/assets/*`)

---

## 5. Pelaporan Kerentanan Bertanggung Jawab (Responsible Disclosure)

Kami menyambut baik pelaporan kerentanan keamanan dari para peneliti dan pengguna komunitas. Jika Anda menemukan potensi celah keamanan pada aplikasi ini:

1. **Kontak Pelaporan:**
   - Kunjungi atau kirimkan laporan melalui: [https://alifakbar.id](https://alifakbar.id)
   - Atau buat private security advisory melalui repositori resmi proyek.
2. **Informasi yang Dibutuhkan:**
   - Deskripsi kerentanan dan potensi dampaknya.
   - Langkah-langkah reproduksi (Proof of Concept) yang jelas.
   - Contoh berkas uji coba (jika relevan).
3. **Komitmen Penanganan:**
   - Tim akan meninjau dan merespons konfirmasi awal dalam kurun waktu $1 \times 24$ jam.
   - Kami berkomitmen memperbaiki kerentanan valid dalam waktu maksimal $3 \times 24$ jam sebelum rilis publik.
