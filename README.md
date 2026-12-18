# MPS SFF-TIS — Manajemen Proyek CCTV & ACS

Aplikasi web berbahasa Indonesia untuk memantau proyek CCTV & ACS Tahap 1
(29 site): dashboard + kurva S, monitoring progres 4 tahap, material,
dokumen A–I, timeplan/Gantt, masterdata, mode presentasi read-only.

- **Publik tapi wajib login.** Pengguna pertama yang dibuat menjadi Admin.
- **Berkas disimpan di Google Drive pemilik** lewat Google Apps Script.
  Aplikasi tidak menyimpan isi berkas di Vercel/database — hanya metadata.
- Stack sederhana, tanpa build step: `public/index.html` (SPA satu file),
  `api/index.js` (Vercel serverless, satu endpoint `POST /api`),
  PostgreSQL (Neon) lewat package `pg`, `gas/Code.gs` (Apps Script).

## Struktur

```
public/index.html   SPA (CSS+JS inline, tanpa CDN)
api/index.js        Serverless function: auth, RBAC, semua action API
gas/Code.gs         Apps Script: upload/download/delete ke Google Drive
local-server.js     Server lokal untuk uji coba (tidak dipakai di Vercel)
vercel.json         Konfigurasi function + header keamanan
.env.example        Contoh environment variables (jangan isi nilai asli di sini)
```

## Environment variables (di Vercel)

| Nama | Isi | Wajib |
|---|---|---|
| `DATABASE_URL` | Connection string PostgreSQL Neon, mis. `postgresql://user:pass@host/db?sslmode=require` | Ya |
| `DRIVE_WEBHOOK_URL` | URL Web app Apps Script, berakhiran `/exec` | Untuk upload/generator |
| `DRIVE_SECRET` | Kata sandi acak panjang; sama persis dengan Script Property `DRIVE_SECRET` di Apps Script | Untuk upload/generator |

Tanpa `DATABASE_URL`, aplikasi menampilkan pesan jelas bahwa database belum
dihubungkan. Tanpa `DRIVE_WEBHOOK_URL`/`DRIVE_SECRET`, upload dan generator
gagal dengan pesan *"Penyimpanan Google Drive belum dihubungkan administrator"*
(tidak ada penyimpanan cadangan ke tempat lain).

Skema tabel dibuat otomatis (`CREATE TABLE IF NOT EXISTS`) saat API pertama
dipanggil, termasuk seed 29 site Tahap 1 bila tabel `sites` masih kosong.

## Deploy ke Vercel (untuk administrator/koordinator)

1. Buat database PostgreSQL di Neon (atau Postgres lain), salin connection string-nya.
2. Import folder ini sebagai project Vercel (framework preset: *Other*; tidak ada build command).
3. Di **Project Settings → Environment Variables**, isi `DATABASE_URL`
   (dan nanti `DRIVE_WEBHOOK_URL` + `DRIVE_SECRET` setelah Apps Script jadi).
4. Deploy, lalu buka URL-nya. Pertama kali dibuka akan muncul form
   **"Buat akun Administrator pertama"** — buat akun Admin dengan password
   minimal 12 karakter yang kuat. Setelah itu form setup tidak muncul lagi.
5. Pasang Apps Script (langkah di bawah), isi dua env Drive, lalu **redeploy**.

## Pasang Google Apps Script (langkah demi langkah untuk Armend)

Ini yang menghubungkan aplikasi ke Google Drive Anda. Berkas akan tersimpan
di Drive akun Google yang dipakai memasang script ini, pada folder
`MPS SFF-TIS/<kategori>/<site>`.

1. Buka <https://script.google.com> dan login dengan akun Google pemilik Drive.
2. Klik **New project** (Proyek baru).
3. Hapus semua isi editor kode, lalu tempel seluruh isi file `gas/Code.gs`
   dari folder ini. Klik ikon simpan (atau Ctrl+S), beri nama mis. `MPS SFF-TIS Drive`.
4. Buat secret: pikirkan kata sandi acak panjang (mis. gabungan 4 kata + angka,
   minimal 24 karakter). Catat baik-baik; jangan dibagikan ke siapa pun dan
   jangan dikirim lewat chat.
5. Di Apps Script, klik ikon gerigi **Project Settings** (kiri) →
   bagian **Script Properties** → **Add script property**:
   - Property: `DRIVE_SECRET`
   - Value: secret dari langkah 4
   Lalu **Save script properties**.
6. Klik **Deploy → New deployment**. Pada *Select type* pilih **Web app**, isi:
   - Description: `MPS SFF-TIS`
   - Execute as: **Me** (akun Anda)
   - Who has access: **Anyone**
   
   Akses "Anyone" diperlukan agar server aplikasi bisa memanggilnya; ini aman
   karena setiap permintaan wajib membawa secret yang benar — tanpa secret,
   permintaan ditolak dan tidak ada berkas yang bisa diakses.
7. Klik **Deploy**, lalu **Authorize access** dan izinkan akses Google Drive
   (pilih akun Anda; bila muncul peringatan "Google hasn't verified this app",
   klik **Advanced → Go to MPS SFF-TIS Drive (unsafe)** — ini script milik Anda sendiri).
8. Salin **Web app URL** yang berakhiran `/exec`.
9. Di Vercel → Project Settings → Environment Variables, isi:
   - `DRIVE_WEBHOOK_URL` = URL `/exec` dari langkah 8
   - `DRIVE_SECRET` = secret yang sama persis dengan langkah 4–5
10. **Redeploy** project Vercel. Buka aplikasi, login sebagai Admin, lalu uji
    upload satu berkas kecil di menu Dokumen. Berkas harus muncul di Google
    Drive pada folder `MPS SFF-TIS/...` dan bisa dipratinjau dari aplikasi.

Catatan Apps Script:

- Bila kode `Code.gs` diubah, buat deployment versi baru:
  **Deploy → Manage deployments → Edit (pensil) → Version: New version → Deploy**,
  agar URL `/exec` yang sama memakai kode terbaru.
- Bila secret diganti, ganti di dua tempat (Script Properties + Vercel) lalu redeploy.
- Hapus dokumen dari aplikasi memindahkan berkas Drive ke sampah (Trash),
  masih bisa dipulihkan dari Drive selama belum dihapus permanen.

## Peran pengguna (RBAC ditegakkan di server)

| Peran | Hak |
|---|---|
| **Admin** | Semua, termasuk pengguna dan bobot tahap |
| **PM** | Kelola site, tim, target mingguan, timeplan, hapus dokumen, kode presentasi + hak Lapangan |
| **Lapangan** | Input progres, material, upload dokumen, generator, snapshot, catatan mingguan |
| **Viewer** | Read-only |

Keamanan: password di-hash scrypt + salt, login gagal 5× mengunci akun
15 menit, pesan error login generik, sesi cookie `httpOnly` dengan idle
timeout 8 jam, ganti password mencabut sesi lain. Kode presentasi hanya
disimpan sebagai hash, berkedaluwarsa, dan bisa dinonaktifkan (sesi yang
sedang terbuka ikut diputus).

## Fitur ringkas

- **Dashboard**: KPI (total site, progres berbobot, material, kelengkapan
  dokumen), kurva S target vs snapshot aktual, progres per region, peta site
  (titik dari lat/lng di peta SVG Indonesia sederhana + daftar per region),
  filter region/site, snapshot & catatan mingguan, foto instalasi (G) &
  layout ABD (F), mode presentasi.
- **Monitoring**: input progres Persiapan/Instalasi/Pengujian/Dokumentasi
  (slider + angka, bobot default 60/20/16/4), riwayat perubahan, material
  per site (CCTV/ACS/Lainnya, 5 status), matriks dokumen site × A–I.
- **Dokumen**: 9 kategori A–I, upload multi-file (maks ±3,5 MB/berkas karena
  batas kiriman Vercel; batas ditampilkan di layar), filter/cari,
  pratinjau/unduh lewat API dari Drive, hapus (Admin/PM, sekalian di Drive),
  generator Berita Acara (HTML → kategori D) dan Data List CSV (→ kategori E).
- **Timeplan**: tugas per site/tim + fase, tanggal rencana vs aktual,
  Gantt sederhana dengan garis hari ini, ekspor CSV.
- **Masterdata**: CRUD site/tim/target, bobot (total 100), pengguna (Admin),
  impor site CSV (kode/nama cocok → diperbarui), ekspor CSV site & progres.

## Maintain untuk administrator

- **Tambah pengguna**: login Admin → Masterdata → Pengguna. Beri peran sesuai
  tugas; jangan berbagi akun Admin.
- **Lupa password pengguna**: Admin membuka Masterdata → Pengguna → Ubah →
  isi password baru (sesi pengguna itu otomatis dicabut). Bila Admin sendiri
  terkunci/lupa, reset lewat database: hapus baris user di tabel `users`
  (Neon SQL editor) — bila itu satu-satunya user, form setup Admin muncul lagi.
  Hati-hati: menghapus semua user membuka form setup ke publik sampai Admin
  pertama dibuat ulang, jadi segera buat ulang.
- **Bobot tahap**: Masterdata → Bobot 4 tahap (Admin), total harus 100.
- **Alamat/BOQ/koordinat site**: Masterdata → Ubah site, atau impor CSV.
- **Backup**: data aplikasi ada di Neon (aktifkan backup/branch Neon bila perlu);
  berkas ada di Google Drive Anda. Metadata dokumen menunjuk `drive_file_id`,
  jadi jangan memindahkan/menghapus berkas Drive secara manual bila masih
  ingin diakses dari aplikasi.
- **Batas berkas**: ±3,5 MB per berkas. Foto besar dari HP sebaiknya
  dikompres/di-resize dulu sebelum upload.

## Jalan lokal (uji coba)

Butuh Node ≥ 18 dan PostgreSQL yang bisa diakses (mis. Neon cabang dev):

```bash
npm install
DATABASE_URL='postgresql://...' \
DRIVE_WEBHOOK_URL='https://script.google.com/macros/s/.../exec' \
DRIVE_SECRET='...' \
npm start
# buka http://localhost:3000
```

Tanpa `DATABASE_URL`, server lokal tetap jalan tetapi API membalas pesan
bahwa `DATABASE_URL` belum diset. Pemeriksaan sintaks: `npm run check`.

## API (ringkas)

Satu endpoint: `POST /api` dengan JSON `{ "action": "...", ... }`.
Action utama: `bootstrap`, `setupAdmin`, `login`, `logout`, `changePassword`,
`dashboard`, `sites`, `siteCreate/siteUpdate/siteDelete/siteImportCsv`,
`exportSitesCsv`, `exportProgressCsv`, `teams`, `teamSave/teamDelete`,
`targetSave/targetDelete`, `weightsUpdate`, `users`, `userSave/userDelete`,
`documents`, `documentUpload/documentDownload/documentDelete`,
`generateBeritaAcara`, `generateDataList`, `progressUpdate`, `progressHistory`,
`materials`, `materialSave/materialDelete`, `documentMatrix`,
`snapshotSave/snapshotDelete`, `weeklyNoteSave/weeklyNoteDelete`,
`presentationCreate/presentationList/presentationDeactivate/presentationLogin`,
`tasks`, `taskSave/taskDelete`, `exportTasksCsv`.
Semua query parameterized; password/secret tidak pernah di-log.
