'use strict';
/**
 * MPS FSS-TIS — satu endpoint serverless: POST /api  { action, ... }
 * Penyimpanan: PostgreSQL (DATABASE_URL) untuk data + metadata berkas.
 * Isi berkas TIDAK disimpan di sini: diteruskan ke Google Apps Script
 * (DRIVE_WEBHOOK_URL + DRIVE_SECRET) yang menyimpannya di Google Drive.
 */
const crypto = require('crypto');
const { neon } = require('@neondatabase/serverless');

const DRIVE_NOT_CONNECTED = 'Penyimpanan berkas belum dihubungkan';
const MAX_FILE_BYTES = Math.floor(3.5 * 1024 * 1024); // batas body Vercel ~4,5 MB; base64 mengembang ~33%
const SESSION_IDLE_MS = 8 * 60 * 60 * 1000;
const ROLES = ['Admin', 'PM', 'Lapangan', 'Viewer'];
const CATEGORIES = {
  A: 'Survey & Desain', B: 'Material & Pengiriman', C: 'Instalasi', D: 'Berita Acara',
  E: 'Data List', F: 'Layout ABD', G: 'Foto Instalasi', H: 'Pengujian & Commissioning',
  I: 'Serah Terima & Lainnya',
};
/* Jumlah dokumen checklist A-G per site (samakan dengan DOC_GROUPS di index.html: 3+8+22+10+10+10+13). */
const DOC_CHECKLIST_PER_SITE = 76;
const MATERIAL_STATUSES = ['Belum datang', 'Dalam pengiriman', 'Tiba di site', 'Terpasang', 'Teruji'];
const MATERIAL_CATEGORIES = ['CCTV', 'ACS', 'Lainnya'];
const DEFAULT_WEIGHTS = { persiapan: 60, instalasi: 20, pengujian: 16, dokumentasi: 4 };
const COMMON_PASSWORDS = new Set([
  'password123456', 'password1234', '123456789012', '1234567890', 'qwerty123456',
  'admin123456', 'administrator', 'letmein12345', 'iloveyou1234', 'indonesia123',
  'jakarta12345', 'telkom123456', 'cctv12345678', 'proyek123456', 'rahasia12345',
]);

// 29 site Tahap 1 — urutan, kelompok region, dan TREG persis seperti ketentuan.
// Nomor 28 (Maumere) region SULAWESI agar urutan tabel utuh; nomor 29 Samarinda
// region KALIMANTAN dengan sort 29 sehingga tampil paling akhir.
const SEED_SITES = [
  ['STO KOTA', 'JAKARTA', 'II'], ['STO KEBAYORAN', 'JAKARTA', 'II'],
  ['STO JATINEGARA', 'JAKARTA', 'II'], ['STO MANGGA BESAR', 'JAKARTA', 'II'],
  ['STO CEMPAKA PUTIH', 'JAKARTA', 'II'],
  ['STO CIREBON', 'JAWA BARAT', 'II'], ['STO CICADAS', 'JAWA BARAT', 'II'],
  ['STO CIKUPA', 'JAWA BARAT', 'II'], ['STO LEMBONG', 'JAWA BARAT', 'II'],
  ['STO KUDUS', 'JAWA TENGAH', 'III'], ['STO PURWOKERTO', 'JAWA TENGAH', 'III'],
  ['STO YOGYAKARTA KOTABARU', 'JAWA TENGAH', 'III'], ['STO SOLO GLADAK', 'JAWA TENGAH', 'III'],
  ['STO PASURUAN', 'JAWA TIMUR', 'III'], ['STO JEMBER COKRO', 'JAWA TIMUR', 'III'],
  ['STO GOMBEL', 'JAWA TIMUR', 'III'],
  ['STO BIMA', 'BALI NUSRA', 'III'],
  ['STO BUKIT TINGGI', 'SUMATERA', 'I'], ['STO PADANG CENTRUM', 'SUMATERA', 'I'],
  ['STO MEDAN CENTRUM', 'SUMATERA', 'I'], ['STO PALEMBANG CENTRUM', 'SUMATERA', 'I'],
  ['STO BANJARMASIN CENTRUM', 'KALIMANTAN', 'IV'], ['STO SEI KAKAP', 'KALIMANTAN', 'IV'],
  ['STO BALIKPAPAN CENTRUM', 'KALIMANTAN', 'IV'],
  ['STO MANADO B', 'SULAWESI', 'V'], ['STO PANIKI', 'SULAWESI', 'V'],
  ['STO PALU 1', 'SULAWESI', 'V'],
  ['STO MAUMERE', 'SULAWESI', 'III'],
  ['STO SAMARINDA', 'KALIMANTAN', 'IV'],
].map((s, i) => ({ name: s[0], region: s[1], treg: s[2], sort: i + 1 }));

/* ---------------- util murni (diuji lokal) ---------------- */
function weightedProgress(site, weights) {
  const w = weights || DEFAULT_WEIGHTS;
  const total = (Number(w.persiapan) || 0) + (Number(w.instalasi) || 0) +
    (Number(w.pengujian) || 0) + (Number(w.dokumentasi) || 0);
  if (!total) return 0;
  const v = (Number(site.prog_persiapan) || 0) * w.persiapan +
    (Number(site.prog_instalasi) || 0) * w.instalasi +
    (Number(site.prog_pengujian) || 0) * w.pengujian +
    (Number(site.prog_dokumentasi) || 0) * w.dokumentasi;
  return Math.round((v / total) * 100) / 100;
}
function validatePassword(password, username, minLen) {
  const p = String(password || '');
  const min = minLen || 6;
  if (p.length < min) return (min <= 4 ? 'PIN' : 'Password') + ' minimal ' + min + ' karakter.';
  if (COMMON_PASSWORDS.has(p.toLowerCase())) return 'Password terlalu umum. Pilih password lain yang lebih kuat.';
  if (username && p.toLowerCase() === String(username).toLowerCase()) return 'Password tidak boleh sama dengan username.';
  if (/^(.)\1+$/.test(p)) return 'Password terlalu mudah ditebak.';
  return null;
}
function clampPercent(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.min(100, Math.max(0, Math.round(n * 100) / 100));
}
function cleanStr(v, max) { return String(v == null ? '' : v).trim().slice(0, max || 500); }
function toInt(v, def) { const n = parseInt(v, 10); return Number.isFinite(n) ? n : (def || 0); }
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function csvCell(v) {
  let s = String(v == null ? '' : v);
  // Netralkan formula injection: sel diawali = + - @ tab/CR diberi awalan petik.
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
function toCsv(headers, rows) {
  return '\uFEFF' + [headers].concat(rows).map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}
/** Parser CSV sederhana (koma atau titik koma, kutip ganda). */
function parseCsv(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  const firstLine = src.split(/\r?\n/)[0] || '';
  const delim = (firstLine.split(';').length > firstLine.split(',').length) ? ';' : ',';
  const rows = []; let row = [], cell = '', inQ = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQ) {
      if (c === '"') { if (src[i + 1] === '"') { cell += '"'; i++; } else inQ = false; }
      else cell += c;
    } else if (c === '"') inQ = true;
    else if (c === delim) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.some((x) => x.trim() !== '')) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((x) => x.trim() !== '')) rows.push(row);
  if (!rows.length) return [];
  const headers = rows[0].map((h) => h.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, ''));
  return rows.slice(1).map((r) => {
    const o = {};
    headers.forEach((h, i) => { o[h] = (r[i] || '').trim(); });
    return o;
  });
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, salt, expectedHex) {
  try {
    const got = crypto.scryptSync(String(password), String(salt), 64);
    const exp = Buffer.from(String(expectedHex), 'hex');
    return exp.length === got.length && crypto.timingSafeEqual(got, exp);
  } catch (_) { return false; }
}
function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function safeFileName(name) {
  return cleanStr(name, 180).replace(/[\\/:*?"<>|]/g, '-').replace(/\s+/g, ' ') || 'berkas';
}
/* Path folder berkas: tolak segmen kosong, ".", "..", dan backslash supaya
   tidak bisa keluar dari folder site. Kosong = root, sah. */
function cleanFolderPath(v) {
  const raw = cleanStr(v, 500);
  if (!raw) return '';
  const segs = raw.split('/').map((x) => x.trim());
  if (segs.some((x) => !x || x === '.' || x === '..' || x.includes('\\'))) {
    throw new ApiError(400, 'Nama folder tidak valid.');
  }
  return segs.join('/');
}
/* MIME hanya pola tipe/subtipe aman; selain itu octet-stream. Mencegah
   MIME rekayasa memecah atribut pratinjau di tampilan. */
function safeMime(m) {
  const s = cleanStr(m, 120).toLowerCase();
  return /^[a-z0-9][a-z0-9.+-]*\/[a-z0-9][a-z0-9.+-]*$/.test(s) ? s : 'application/octet-stream';
}

/* ---------------- database ---------------- */
let sqlClient = null;
let schemaReady = null;
function getSql() {
  if (sqlClient) return sqlClient;
  if (!process.env.DATABASE_URL) return null;
  sqlClient = neon(process.env.DATABASE_URL);
  return sqlClient;
}
async function q(sql, params) {
  const rows = await getSql().query(sql, params || []);
  return { rows };
}

/* Naikkan versi ini setiap kali skema di bawah berubah, supaya server yang
   baru bangun (cold start) tidak menjalankan ulang ~35 DDL berurutan:
   cukup 1 query cek versi. Tanpa ini report PIC terasa lama terkirim. */
const SCHEMA_VERSION = '2026-12-28-1';
async function ensureSchema() {
  if (schemaReady) return schemaReady;
  schemaReady = (async () => {
    try {
      const v = await q(`SELECT value FROM settings WHERE key='schema_version'`);
      if (v.rows.length && v.rows[0].value === SCHEMA_VERSION) return;
    } catch (e) { /* tabel settings belum ada: jalankan DDL lengkap di bawah */ }
    await q(`CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
      password_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'Viewer',
      active BOOLEAN NOT NULL DEFAULT TRUE, failed_attempts INT NOT NULL DEFAULT 0,
      locked_until TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS presentation_codes (
      id SERIAL PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, label TEXT NOT NULL DEFAULT '',
      expires_at TIMESTAMPTZ NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE,
      created_by TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      last_used_at TIMESTAMPTZ)`);
    await q(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL DEFAULT 'user',
      presentation_id INT REFERENCES presentation_codes(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS teams (
      id SERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, leader TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS sites (
      id SERIAL PRIMARY KEY, code TEXT NOT NULL DEFAULT '', name TEXT UNIQUE NOT NULL,
      region TEXT NOT NULL DEFAULT '', treg TEXT NOT NULL DEFAULT '',
      address TEXT NOT NULL DEFAULT '', lat DOUBLE PRECISION, lng DOUBLE PRECISION,
      boq_indoor INT NOT NULL DEFAULT 0, boq_outdoor INT NOT NULL DEFAULT 0,
      boq_acs INT NOT NULL DEFAULT 0,
      team_id INT REFERENCES teams(id) ON DELETE SET NULL,
      sort INT NOT NULL DEFAULT 999,
      prog_persiapan DOUBLE PRECISION NOT NULL DEFAULT 0,
      prog_instalasi DOUBLE PRECISION NOT NULL DEFAULT 0,
      prog_pengujian DOUBLE PRECISION NOT NULL DEFAULT 0,
      prog_dokumentasi DOUBLE PRECISION NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value JSONB NOT NULL)`);
    await q(`CREATE TABLE IF NOT EXISTS weekly_targets (
      id SERIAL PRIMARY KEY, week_label TEXT NOT NULL, week_date DATE NOT NULL,
      target_percent DOUBLE PRECISION NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS snapshots (
      id SERIAL PRIMARY KEY, week_label TEXT NOT NULL, week_date DATE NOT NULL,
      planned_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
      actual_percent DOUBLE PRECISION NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS weekly_notes (
      id SERIAL PRIMARY KEY, week_label TEXT NOT NULL DEFAULT '', content TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS progress_history (
      id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      username TEXT NOT NULL DEFAULT '', old_values JSONB NOT NULL, new_values JSONB NOT NULL,
      note TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS materials (
      id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      name TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'CCTV',
      qty_planned INT NOT NULL DEFAULT 0, qty_installed INT NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'Belum datang', notes TEXT NOT NULL DEFAULT '',
      updated_by TEXT NOT NULL DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS documents (
      id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      category TEXT NOT NULL, name TEXT NOT NULL, mime TEXT NOT NULL DEFAULT '',
      size BIGINT NOT NULL DEFAULT 0, drive_file_id TEXT NOT NULL DEFAULT '',
      drive_url TEXT NOT NULL DEFAULT '', uploaded_by TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS tasks (
      id SERIAL PRIMARY KEY, site_id INT REFERENCES sites(id) ON DELETE CASCADE,
      team_id INT REFERENCES teams(id) ON DELETE SET NULL,
      title TEXT NOT NULL, phase TEXT NOT NULL DEFAULT '',
      planned_start DATE, planned_end DATE, actual_start DATE, actual_end DATE,
      progress DOUBLE PRECISION NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS daily_reports (
      id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      report_date DATE NOT NULL, pic_name TEXT NOT NULL DEFAULT '', pic_phone TEXT NOT NULL DEFAULT '',
      weather TEXT NOT NULL DEFAULT '', activity TEXT NOT NULL, manpower INT NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'On Track', obstacle TEXT NOT NULL DEFAULT '',
      solution TEXT NOT NULL DEFAULT '', tomorrow_plan TEXT NOT NULL DEFAULT '',
      target_date DATE, notes TEXT NOT NULL DEFAULT '', telegram_sent BOOLEAN NOT NULL DEFAULT FALSE,
      created_by TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS po_name TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS sow TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS telegram_chat_id TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE users ADD COLUMN IF NOT EXISTS site_id INTEGER REFERENCES sites(id) ON DELETE SET NULL`);
    // Cakupan kode presentasi: NULL/kosong = semua site; site_id = satu site; region = satu region/area.
    await q(`ALTER TABLE presentation_codes ADD COLUMN IF NOT EXISTS site_id INTEGER REFERENCES sites(id) ON DELETE SET NULL`);
    await q(`ALTER TABLE presentation_codes ADD COLUMN IF NOT EXISTS region TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE daily_reports ADD COLUMN IF NOT EXISTS photo_url TEXT NOT NULL DEFAULT ''`);
    await q(`CREATE TABLE IF NOT EXISTS boq_items (
      id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      number TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, target DOUBLE PRECISION NOT NULL DEFAULT 0,
      category TEXT NOT NULL DEFAULT 'FSS', weight DOUBLE PRECISION NOT NULL DEFAULT 0,
      is_header BOOLEAN NOT NULL DEFAULT FALSE, sort INT NOT NULL DEFAULT 999,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`ALTER TABLE daily_reports ADD COLUMN IF NOT EXISTS week_no INT NOT NULL DEFAULT 1`);
    await q(`ALTER TABLE daily_reports ADD COLUMN IF NOT EXISTS day_no INT NOT NULL DEFAULT 1`);
    await q(`ALTER TABLE daily_reports ADD COLUMN IF NOT EXISTS progress_total DOUBLE PRECISION NOT NULL DEFAULT 0`);
    await q(`ALTER TABLE daily_reports ADD COLUMN IF NOT EXISTS matrix JSONB NOT NULL DEFAULT '{}'::jsonb`);

    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS area TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS personnel TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS target_mode TEXT NOT NULL DEFAULT 'kumulatif'`);
    await q(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS weekly_targets JSONB NOT NULL DEFAULT '[]'::jsonb`);
    await q(`ALTER TABLE documents ADD COLUMN IF NOT EXISTS folder_path TEXT NOT NULL DEFAULT ''`);
    await q(`ALTER TABLE tasks ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT ''`);
    await q(`CREATE TABLE IF NOT EXISTS doc_folders (id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, parent_path TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(site_id,parent_path,name))`);
    await q(`CREATE TABLE IF NOT EXISTS berita_acara (id SERIAL PRIMARY KEY, site_id INT REFERENCES sites(id) ON DELETE SET NULL, title TEXT NOT NULL, ba_date DATE, document_id INT REFERENCES documents(id) ON DELETE SET NULL, created_by TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS weekly_progress (id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, week_no INT NOT NULL, actual DOUBLE PRECISION NOT NULL DEFAULT 0, updated_by TEXT NOT NULL DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(site_id,week_no))`);
    await q(`CREATE TABLE IF NOT EXISTS weekly_progress_history (id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, week_no INT NOT NULL, value DOUBLE PRECISION NOT NULL DEFAULT 0, username TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS material_items (id SERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await q(`CREATE TABLE IF NOT EXISTS material_matrix (id SERIAL PRIMARY KEY, item_name TEXT NOT NULL, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(item_name,site_id))`);
    await q(`CREATE TABLE IF NOT EXISTS doc_checklist (id SERIAL PRIMARY KEY, site_id INT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, group_code TEXT NOT NULL, doc_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(site_id,group_code,doc_name))`);
    await q(`CREATE TABLE IF NOT EXISTS prayer_reminder_log (id SERIAL PRIMARY KEY, log_date DATE NOT NULL, prayer TEXT NOT NULL, city TEXT NOT NULL, sent_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(log_date,prayer,city))`);
    // Seed 29 site Tahap 1 bila tabel sites kosong.
    const c = await q('SELECT COUNT(*)::int AS n FROM sites');
    if (c.rows[0].n === 0) {
      for (const s of SEED_SITES) {
        await q(`INSERT INTO sites (name, region, treg, address, boq_indoor, boq_outdoor, boq_acs, sort)
                 VALUES ($1,$2,$3,'',0,0,0,$4) ON CONFLICT (name) DO NOTHING`,
          [s.name, s.region, s.treg, s.sort]);
      }
    }
    await q(`INSERT INTO settings (key, value) VALUES ('weights', $1::jsonb)
             ON CONFLICT (key) DO NOTHING`, [JSON.stringify(DEFAULT_WEIGHTS)]);
    await q(`INSERT INTO settings (key, value) VALUES ('schema_version', $1::jsonb)
             ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, [JSON.stringify(SCHEMA_VERSION)]);
  })();
  try { await schemaReady; } catch (e) { schemaReady = null; throw e; }
  return schemaReady;
}
async function getWeights() {
  const r = await q(`SELECT value FROM settings WHERE key='weights'`);
  if (!r.rows.length) return { ...DEFAULT_WEIGHTS };
  const v = typeof r.rows[0].value === 'string' ? JSON.parse(r.rows[0].value) : r.rows[0].value;
  return { ...DEFAULT_WEIGHTS, ...v };
}

/* ---------------- sesi & RBAC ---------------- */
function parseCookies(req) {
  const out = {};
  String((req.headers && req.headers.cookie) || '').split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}
function isHttps(req) {
  return String((req.headers && req.headers['x-forwarded-proto']) || '').includes('https');
}
function setSessionCookie(res, req, token) {
  const secure = isHttps(req) ? '; Secure' : '';
  res.setHeader('Set-Cookie',
    `mps_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_IDLE_MS / 1000}${secure}`);
}
function clearSessionCookie(res, req) {
  const secure = isHttps(req) ? '; Secure' : '';
  res.setHeader('Set-Cookie', `mps_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secure}`);
}
async function createSession(res, req, userId, kind, presentationId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await q(`INSERT INTO sessions (token_hash, user_id, kind, presentation_id) VALUES ($1,$2,$3,$4)`,
    [sha256(token), userId || null, kind || 'user', presentationId || null]);
  setSessionCookie(res, req, token);
  return token;
}
/** Kembalikan {kind:'user', user} | {kind:'presentation'} | null. Idle timeout 8 jam. */
async function getAuth(req) {
  const token = parseCookies(req).mps_session;
  if (!token) return null;
  const r = await q(`SELECT s.token_hash, s.kind, s.last_seen_at, s.presentation_id,
      u.id AS user_id, u.username, u.name, u.role, u.active, u.site_id,
      p.active AS pres_active, p.expires_at AS pres_expires, p.site_id AS pres_site_id, p.region AS pres_region
    FROM sessions s
    LEFT JOIN users u ON u.id = s.user_id
    LEFT JOIN presentation_codes p ON p.id = s.presentation_id
    WHERE s.token_hash = $1`, [sha256(token)]);
  if (!r.rows.length) return null;
  const s = r.rows[0];
  if (Date.now() - new Date(s.last_seen_at).getTime() > SESSION_IDLE_MS) {
    await q('DELETE FROM sessions WHERE token_hash=$1', [s.token_hash]);
    return null;
  }
  if (s.kind === 'presentation') {
    if (!s.pres_active || new Date(s.pres_expires).getTime() < Date.now()) {
      await q('DELETE FROM sessions WHERE token_hash=$1', [s.token_hash]);
      return null;
    }
    if (Date.now() - new Date(s.last_seen_at).getTime() > 60000) {
      await q('UPDATE sessions SET last_seen_at=now() WHERE token_hash=$1', [s.token_hash]);
    }
    return { kind: 'presentation', site_id: s.pres_site_id || null, region: s.pres_region || '' };
  }
  if (!s.user_id || !s.active) return null;
  // Perbarui last_seen paling sering semenit sekali, bukan tiap request.
  if (Date.now() - new Date(s.last_seen_at).getTime() > 60000) {
    await q('UPDATE sessions SET last_seen_at=now() WHERE token_hash=$1', [s.token_hash]);
  }
  return { kind: 'user', user: { id: s.user_id, username: s.username, name: s.name, role: s.role, site_id: s.site_id || null } };
}
class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
function requireAuth(auth) {
  if (!auth) throw new ApiError(401, 'Silakan login terlebih dahulu.');
  return auth;
}
function requireRole(auth, roles) {
  requireAuth(auth);
  if (auth.kind !== 'user' || !roles.includes(auth.user.role)) {
    throw new ApiError(403, 'Peran Anda tidak diizinkan melakukan tindakan ini.');
  }
  return auth.user;
}
const CAN_READ = ['Admin', 'PM', 'Lapangan', 'Viewer'];
const CAN_FIELD = ['Admin', 'PM', 'Lapangan'];      // progres, material, upload, catatan
const CAN_MANAGE = ['Admin', 'PM'];                 // site, tim, target, timeplan, dokumen hapus
function requireRead(auth) {
  requireAuth(auth);
  if (auth.kind === 'presentation') return { username: '(presentasi)', role: 'Viewer' };
  if (!CAN_READ.includes(auth.user.role)) throw new ApiError(403, 'Tidak diizinkan.');
  return auth.user;
}
/** Baca khusus akun login. Sesi presentasi hanya boleh dashboard (+ pratinjau Layout/Foto). */
function requireUserRead(auth) {
  requireAuth(auth);
  if (auth.kind === 'presentation') {
    throw new ApiError(403, 'Mode presentasi hanya untuk melihat dashboard.');
  }
  if (!CAN_READ.includes(auth.user.role)) throw new ApiError(403, 'Tidak diizinkan.');
  return auth.user;
}

/* Batas site PIC/Operator: role Lapangan dengan site_id hanya site itu.
   Lapangan site_id NULL (ALL), Admin, PM, Viewer: tidak dibatasi. */
function scopeSiteId(auth) {
  if (auth && auth.kind === 'user' && auth.user.role === 'Lapangan' && auth.user.site_id) {
    return toInt(auth.user.site_id);
  }
  return null;
}
function assertSiteScope(auth, siteId) {
  const scope = scopeSiteId(auth);
  if (scope && toInt(siteId) !== scope) {
    throw new ApiError(403, 'Site ini bukan akses Anda. Anda hanya dapat melihat site yang ditentukan.');
  }
}
function filterSitesScope(auth, sites) {
  const scope = scopeSiteId(auth);
  return scope ? sites.filter((s) => s.id === scope) : sites;
}

/* ---------------- Google Drive via Apps Script ---------------- */
function driveConfigured() {
  return Boolean(process.env.DRIVE_WEBHOOK_URL && process.env.DRIVE_SECRET);
}
async function driveCall(payload) {
  if (!driveConfigured()) throw new ApiError(503, DRIVE_NOT_CONNECTED + '. Hubungi administrator untuk menghubungkannya, lalu coba lagi.');
  let resp;
  try {
    resp = await fetch(process.env.DRIVE_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: process.env.DRIVE_SECRET, ...payload }),
      redirect: 'follow',
    });
  } catch (_) {
    throw new ApiError(502, 'Gagal menghubungi penyimpanan berkas. Coba lagi beberapa saat.');
  }
  const text = await resp.text();
  let data;
  try { data = JSON.parse(text); } catch (_) {
    throw new ApiError(502, 'Penyimpanan berkas memberi respons tidak dikenal. Hubungi administrator.');
  }
  if (!resp.ok || data.error) {
    throw new ApiError(502, 'Penyimpanan berkas menolak permintaan: ' + cleanStr(data.error || resp.status, 200));
  }
  return data;
}
async function driveUpload(name, mime, base64, folderPath) {
  return driveCall({ op: 'upload', name: safeFileName(name), mime: mime || 'application/octet-stream', base64, folderPath });
}

/* ---------------- data bersama ---------------- */
/* Field sensitif site (alamat, PO, SOW, chat Telegram, personel) hanya untuk
   Admin/PM. Sesi presentasi, Viewer, dan Operator/Lapangan tidak menerimanya
   sama sekali di respons API, bukan sekadar disembunyikan di tampilan. */
const SITE_SENSITIVE_FIELDS = ['address', 'po_name', 'sow', 'telegram_chat_id', 'personnel'];
function canSeeSiteSensitive(auth) {
  return Boolean(auth && auth.kind === 'user' && CAN_MANAGE.includes(auth.user.role));
}
async function listSites(auth) {
  const r = await q(`SELECT s.*, t.name AS team_name FROM sites s
    LEFT JOIN teams t ON t.id = s.team_id ORDER BY s.sort ASC, s.name ASC`);
  return filterSitesScope(auth, r.rows.map((row) => normalizeSite(row, auth)));
}
function normalizeSite(s, auth) {
  const out = {
    id: s.id, code: s.code || '', name: s.name, region: s.region, treg: s.treg,
    lat: s.lat == null ? null : Number(s.lat),
    lng: s.lng == null ? null : Number(s.lng),
    boq_indoor: toInt(s.boq_indoor), boq_outdoor: toInt(s.boq_outdoor), boq_acs: toInt(s.boq_acs),
    team_id: s.team_id || null, team_name: s.team_name || '', sort: toInt(s.sort, 999),
    prog_persiapan: Number(s.prog_persiapan) || 0, prog_instalasi: Number(s.prog_instalasi) || 0,
    prog_pengujian: Number(s.prog_pengujian) || 0, prog_dokumentasi: Number(s.prog_dokumentasi) || 0,
    area: s.area || '', target_mode: s.target_mode || 'kumulatif',
    weekly_targets: Array.isArray(s.weekly_targets) ? s.weekly_targets : (typeof s.weekly_targets==='string' ? JSON.parse(s.weekly_targets||'[]') : []),
  };
  if (canSeeSiteSensitive(auth)) {
    out.address = s.address || '';
    out.po_name = s.po_name || '';
    out.sow = s.sow || '';
    out.telegram_chat_id = s.telegram_chat_id || '';
    out.personnel = s.personnel || '';
  }
  return out;
}
async function getSite(id, auth) {
  const r = await q(`SELECT s.*, t.name AS team_name FROM sites s
    LEFT JOIN teams t ON t.id = s.team_id WHERE s.id=$1`, [toInt(id)]);
  if (!r.rows.length) throw new ApiError(404, 'Site tidak ditemukan.');
  return normalizeSite(r.rows[0], auth);
}
function dateStr(v) {
  if (!v) return '';
  const d = v instanceof Date ? v : new Date(v);
  if (isNaN(d)) return cleanStr(v, 10);
  return d.toISOString().slice(0, 10);
}
function validDateOrNull(v) {
  const s = cleanStr(v, 10);
  return /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : null;
}

/* ---------------- actions ---------------- */
const actions = {};

actions.bootstrap = async (ctx) => {
  const c = await q('SELECT COUNT(*)::int AS n FROM users');
  let bootUser = ctx.auth && ctx.auth.kind === 'user' ? { ...ctx.auth.user } : null;
  if (bootUser) { bootUser.site_id = bootUser.site_id || null; bootUser.siteName = 'ALL'; const sr = await q('SELECT s.name FROM users u LEFT JOIN sites s ON s.id=u.site_id WHERE u.id=$1', [bootUser.id]); if (sr.rows.length && sr.rows[0].name) bootUser.siteName = sr.rows[0].name; }
  return {
    needsSetup: c.rows[0].n === 0,
    user: bootUser,
    presentation: Boolean(ctx.auth && ctx.auth.kind === 'presentation'),
    driveConfigured: driveConfigured(),
    categories: CATEGORIES, roles: ROLES,
    materialStatuses: MATERIAL_STATUSES, materialCategories: MATERIAL_CATEGORIES,
    maxFileBytes: MAX_FILE_BYTES,
  };
};

actions.setupAdmin = async (ctx) => {
  const c = await q('SELECT COUNT(*)::int AS n FROM users');
  if (c.rows[0].n > 0) throw new ApiError(409, 'Administrator pertama sudah dibuat. Silakan login.');
  const username = cleanStr(ctx.body.username, 50).toLowerCase();
  const name = cleanStr(ctx.body.name, 100);
  if (!/^[a-z0-9._-]{3,50}$/.test(username)) throw new ApiError(400, 'Username 3–50 karakter: huruf kecil, angka, titik, garis bawah, atau strip.');
  if (!name) throw new ApiError(400, 'Nama wajib diisi.');
  const err = validatePassword(ctx.body.password, username, 6);
  if (err) throw new ApiError(400, err);
  const { salt, hash } = hashPassword(ctx.body.password);
  const r = await q(`INSERT INTO users (username, name, password_hash, salt, role)
    VALUES ($1,$2,$3,$4,'Admin') RETURNING id, username, name, role`, [username, name, hash, salt]);
  await createSession(ctx.res, ctx.req, r.rows[0].id, 'user', null);
  return { user: r.rows[0] };
};

actions.login = async (ctx) => {
  const username = cleanStr(ctx.body.username, 50).toLowerCase();
  const generic = new ApiError(401, 'Username atau password salah.');
  const r = await q('SELECT * FROM users WHERE username=$1', [username]);
  if (!r.rows.length) { hashPassword('penyeimbang-waktu'); throw generic; }
  const u = r.rows[0];
  if (u.locked_until && new Date(u.locked_until).getTime() > Date.now()) throw generic;
  if (!u.active || !verifyPassword(ctx.body.password || '', u.salt, u.password_hash)) {
    const failed = toInt(u.failed_attempts) + 1;
    if (failed >= 5) {
      await q('UPDATE users SET failed_attempts=0, locked_until=$2 WHERE id=$1',
        [u.id, new Date(Date.now() + 15 * 60 * 1000).toISOString()]);
    } else {
      await q('UPDATE users SET failed_attempts=$2 WHERE id=$1', [u.id, failed]);
    }
    throw generic;
  }
  await q('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=$1', [u.id]);
  await createSession(ctx.res, ctx.req, u.id, 'user', null);
  let siteName='ALL'; if(u.site_id){const sr=await q('SELECT name FROM sites WHERE id=$1',[u.site_id]); if(sr.rows.length) siteName=sr.rows[0].name;} return { user: { id: u.id, username: u.username, name: u.name, role: u.role, site_id: u.site_id || null, siteName } };
};

actions.logout = async (ctx) => {
  const token = parseCookies(ctx.req).mps_session;
  if (token) await q('DELETE FROM sessions WHERE token_hash=$1', [sha256(token)]);
  clearSessionCookie(ctx.res, ctx.req);
  return { ok: true };
};

actions.changePassword = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_READ);
  const r = await q('SELECT * FROM users WHERE id=$1', [user.id]);
  if (!r.rows.length || !verifyPassword(ctx.body.currentPassword || '', r.rows[0].salt, r.rows[0].password_hash)) {
    throw new ApiError(401, 'Password saat ini salah.');
  }
  const err = validatePassword(ctx.body.newPassword, user.username, user.role === 'Lapangan' ? 4 : 6);
  if (err) throw new ApiError(400, err);
  const { salt, hash } = hashPassword(ctx.body.newPassword);
  await q('UPDATE users SET password_hash=$2, salt=$3, updated_at=now() WHERE id=$1', [user.id, hash, salt]);
  // Cabut sesi lain, pertahankan sesi ini.
  const token = parseCookies(ctx.req).mps_session;
  await q('DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2', [user.id, sha256(token || '')]);
  return { ok: true };
};

actions.dashboard = async (ctx) => {
  requireRead(ctx.auth);
  const weights = await getWeights();
  let sites = await listSites(ctx.auth);
  const region = cleanStr(ctx.body.region, 80);
  const siteId = toInt(ctx.body.siteId);
  // Kunci cakupan kode presentasi di server: site tertentu / region tertentu
  // tidak bisa dilampaui lewat filter dari penerima link.
  const presScope = ctx.auth.kind === 'presentation'
    ? { site_id: ctx.auth.site_id || null, region: ctx.auth.region || '' } : null;
  if (presScope && presScope.site_id) sites = sites.filter((s) => s.id === presScope.site_id);
  else if (presScope && presScope.region) sites = sites.filter((s) => s.region === presScope.region);
  const allRegions = [...new Set(sites.map((s) => s.region).filter(Boolean))];
  if (region) sites = sites.filter((s) => s.region === region);
  if (siteId) sites = sites.filter((s) => s.id === siteId);
  const ids = sites.map((s) => s.id);
  /* KPI nyambung menu duplicate, fallback data lama/simulasi:
     - Progres site: aktual weekly_progress minggu terakhir bila ada barisnya,
       selain itu weightedProgress prog_* lama.
     - Material: bila ada baris material_matrix untuk site terfilter,
       terpasang = sel OK, rencana = (jumlah material_items x jumlah site)
       dikurangi sel '-' (tidak dibutuhkan); selain itu materials lama.
     - Dokumen: bila ada baris doc_checklist, terisi = sel OK,
       total = (76 dokumen A-G x jumlah site) dikurangi sel '-';
       selain itu slot kategori dokumen A-I lama. */
  const weeklyLatest = {};
  if (ids.length) {
    const wp = await q(`SELECT DISTINCT ON (site_id) site_id, actual FROM weekly_progress
      WHERE site_id = ANY($1::int[]) ORDER BY site_id, week_no DESC`, [ids]);
    wp.rows.forEach((row) => { weeklyLatest[row.site_id] = clampPercent(row.actual); });
  }
  sites = sites.map((s) => ({
    ...s,
    weighted: Object.prototype.hasOwnProperty.call(weeklyLatest, s.id)
      ? weeklyLatest[s.id] : weightedProgress(s, weights),
    progress_source: Object.prototype.hasOwnProperty.call(weeklyLatest, s.id) ? 'mingguan' : 'tahap',
  }));
  const overall = sites.length
    ? Math.round((sites.reduce((a, s) => a + s.weighted, 0) / sites.length) * 100) / 100 : 0;

  let matPlanned = 0, matInstalled = 0, materialSource = 'lama';
  if (ids.length) {
    const mm = await q(`SELECT COUNT(*)::int AS cells,
      COUNT(*) FILTER (WHERE status='OK')::int AS ok,
      COUNT(*) FILTER (WHERE status='-')::int AS na
      FROM material_matrix WHERE site_id = ANY($1::int[])`, [ids]);
    if (mm.rows[0].cells > 0) {
      const itemCount = (await q('SELECT COUNT(*)::int AS n FROM material_items')).rows[0].n;
      materialSource = 'matrix';
      matInstalled = mm.rows[0].ok;
      matPlanned = Math.max(matInstalled,
        (itemCount > 0 ? itemCount * sites.length : mm.rows[0].cells) - mm.rows[0].na);
    } else {
      const m = await q(`SELECT COALESCE(SUM(qty_planned),0)::int AS planned,
        COALESCE(SUM(qty_installed),0)::int AS installed FROM materials WHERE site_id = ANY($1::int[])`, [ids]);
      matPlanned = m.rows[0].planned; matInstalled = m.rows[0].installed;
    }
  }
  let docFilled = 0;
  const matrix = {};
  if (ids.length) {
    const d = await q(`SELECT site_id, category, COUNT(*)::int AS n FROM documents
      WHERE site_id = ANY($1::int[]) GROUP BY site_id, category`, [ids]);
    d.rows.forEach((row) => {
      if (!matrix[row.site_id]) matrix[row.site_id] = {};
      matrix[row.site_id][row.category] = row.n;
      docFilled++;
    });
  }
  let docTotal = sites.length * 9, docSource = 'lama';
  if (ids.length) {
    const dc = await q(`SELECT COUNT(*)::int AS cells,
      COUNT(*) FILTER (WHERE status='OK')::int AS ok,
      COUNT(*) FILTER (WHERE status='-')::int AS na
      FROM doc_checklist WHERE site_id = ANY($1::int[])`, [ids]);
    if (dc.rows[0].cells > 0) {
      docSource = 'checklist';
      docFilled = dc.rows[0].ok;
      docTotal = Math.max(docFilled, DOC_CHECKLIST_PER_SITE * sites.length - dc.rows[0].na);
    }
  }
  const docPercent = docTotal ? Math.round((docFilled / docTotal) * 10000) / 100 : 0;

  const byRegion = {};
  sites.forEach((s) => {
    if (!byRegion[s.region]) byRegion[s.region] = { region: s.region, count: 0, sum: 0 };
    byRegion[s.region].count++; byRegion[s.region].sum += s.weighted;
  });
  const regionProgress = Object.values(byRegion).map((r) => ({
    region: r.region, count: r.count, progress: Math.round((r.sum / r.count) * 100) / 100,
  }));

  const targets = await q('SELECT * FROM weekly_targets ORDER BY week_date ASC, id ASC');
  const scoped = scopeSiteId(ctx.auth);
  const snaps = scoped ? { rows: [] } : await q('SELECT * FROM snapshots ORDER BY week_date ASC, id ASC');
  const notes = (scoped || (presScope && (presScope.site_id || presScope.region))) ? { rows: [] } : await q('SELECT * FROM weekly_notes ORDER BY created_at DESC LIMIT 20');
  let mediaDocs = [];
  if (ids.length) {
    const md = await q(`SELECT d.id, d.site_id, d.category, d.name, d.mime, d.size, d.drive_url, d.created_at, s.name AS site_name
      FROM documents d JOIN sites s ON s.id=d.site_id
      WHERE d.category IN ('F','G') AND d.site_id = ANY($1::int[])
      ORDER BY d.created_at DESC LIMIT 60`, [ids]);
    mediaDocs = ctx.auth.kind === 'presentation'
      ? md.rows.map((d) => ({ ...d, drive_url: null }))
      : md.rows;
  }
  const sim = await q(`SELECT value FROM settings WHERE key='simulation'`);
  return {
    presentationScope: presScope ? {
      site_id: presScope.site_id, region: presScope.region,
      site_name: presScope.site_id && sites.length ? sites[0].name : '',
    } : null,
    simulation: Boolean(sim.rows.length && sim.rows[0].value === true),
    weights, sites, regions: allRegions, regionProgress, matrix,
    kpi: {
      totalSites: sites.length, overallProgress: overall,
      materialPlanned: matPlanned, materialInstalled: matInstalled,
      docPercent, docFilled, docTotal, materialSource, docSource,
    },
    targets: targets.rows.map((t) => ({ ...t, week_date: dateStr(t.week_date), target_percent: Number(t.target_percent) })),
    snapshots: snaps.rows.map((t) => ({
      ...t, week_date: dateStr(t.week_date),
      planned_percent: Number(t.planned_percent), actual_percent: Number(t.actual_percent),
    })),
    notes: notes.rows, mediaDocs,
  };
};

/* ---- masterdata: site, tim, target, bobot, pengguna ---- */
actions.sites = async (ctx) => { requireUserRead(ctx.auth); return { sites: await listSites(ctx.auth), weights: await getWeights() }; };

function siteFields(b) {
  const lat = b.lat === '' || b.lat == null ? null : Number(b.lat);
  const lng = b.lng === '' || b.lng == null ? null : Number(b.lng);
  if (lat != null && (!Number.isFinite(lat) || lat < -90 || lat > 90)) throw new ApiError(400, 'Latitude tidak valid (-90 s.d. 90).');
  if (lng != null && (!Number.isFinite(lng) || lng < -180 || lng > 180)) throw new ApiError(400, 'Longitude tidak valid (-180 s.d. 180).');
  return {
    code: cleanStr(b.code, 50), name: cleanStr(b.name, 120), region: cleanStr(b.region, 80),
    treg: cleanStr(b.treg, 20), address: cleanStr(b.address, 500), lat, lng,
    boq_indoor: Math.max(0, toInt(b.boq_indoor)), boq_outdoor: Math.max(0, toInt(b.boq_outdoor)),
    boq_acs: Math.max(0, toInt(b.boq_acs)),
    team_id: toInt(b.team_id) || null, sort: toInt(b.sort, 999),
  };
}
actions.siteCreate = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const f = siteFields(ctx.body);
  if (!f.name) throw new ApiError(400, 'Nama site wajib diisi.');
  try {
    const r = await q(`INSERT INTO sites (code,name,region,treg,address,lat,lng,boq_indoor,boq_outdoor,boq_acs,team_id,sort,po_name,sow,telegram_chat_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id`,
      [f.code, f.name, f.region, f.treg, f.address, f.lat, f.lng, f.boq_indoor, f.boq_outdoor, f.boq_acs, f.team_id, f.sort,
       cleanStr(ctx.body.po_name, 200), cleanStr(ctx.body.sow, 500), cleanStr(ctx.body.telegram_chat_id, 60)]);
    return { site: await getSite(r.rows[0].id, ctx.auth) };
  } catch (e) {
    if (String(e.message).includes('unique') || e.code === '23505') throw new ApiError(409, 'Nama site sudah ada.');
    throw e;
  }
};
actions.siteUpdate = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const id = toInt(ctx.body.id); await getSite(id);
  const f = siteFields(ctx.body);
  if (!f.name) throw new ApiError(400, 'Nama site wajib diisi.');
  try {
    await q(`UPDATE sites SET code=$2,name=$3,region=$4,treg=$5,address=$6,lat=$7,lng=$8,
      boq_indoor=$9,boq_outdoor=$10,boq_acs=$11,team_id=$12,sort=$13,po_name=COALESCE($14,po_name),sow=COALESCE($15,sow),telegram_chat_id=COALESCE($16,telegram_chat_id),updated_at=now() WHERE id=$1`,
      [id, f.code, f.name, f.region, f.treg, f.address, f.lat, f.lng, f.boq_indoor, f.boq_outdoor, f.boq_acs, f.team_id, f.sort, ctx.body.po_name||null, ctx.body.sow||null, ctx.body.telegram_chat_id||null]);
  } catch (e) {
    if (String(e.message).includes('unique') || e.code === '23505') throw new ApiError(409, 'Nama site sudah ada.');
    throw e;
  }
  return { site: await getSite(id, ctx.auth) };
};
actions.siteDelete = async (ctx) => {
  requireRole(ctx.auth, ['Admin']);
  const site = await getSite(ctx.body.id, ctx.auth);
  // Jangan hapus site yang masih menjadi cakupan user/kode presentasi:
  // ON DELETE SET NULL akan diam-diam memperluas cakupan mereka jadi semua site.
  const scopedUsers = await q('SELECT COUNT(*)::int AS n FROM users WHERE site_id=$1', [site.id]);
  const scopedCodes = await q('SELECT COUNT(*)::int AS n FROM presentation_codes WHERE site_id=$1', [site.id]);
  if (scopedUsers.rows[0].n > 0 || scopedCodes.rows[0].n > 0) {
    throw new ApiError(409, 'Site ' + site.name + ' tidak dapat dihapus karena masih dipakai cakupan '
      + scopedUsers.rows[0].n + ' pengguna dan ' + scopedCodes.rows[0].n
      + ' kode presentasi. Pindahkan cakupan pengguna/kode itu ke site lain atau ALL terlebih dahulu, supaya akses mereka tidak diam-diam melebar ke semua site.');
  }
  await q('DELETE FROM sites WHERE id=$1', [site.id]);
  return { ok: true, note: 'Metadata site terhapus. Berkas tidak ikut dihapus.' };
};
actions.siteImportCsv = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const rows = parseCsv(ctx.body.csv || '');
  if (!rows.length) throw new ApiError(400, 'CSV kosong atau tidak terbaca. Baris pertama harus berisi judul kolom.');
  let created = 0, updated = 0, skipped = 0;
  const errors = [];
  for (const [idx, row] of rows.entries()) {
    const name = cleanStr(row.nama || row.name || row.site || row.nama_site, 120);
    const code = cleanStr(row.kode || row.code, 50);
    if (!name && !code) { skipped++; continue; }
    try {
      let existing = null;
      if (code) {
        const r = await q('SELECT * FROM sites WHERE code=$1 AND code<>\'\'', [code]);
        if (r.rows.length) existing = r.rows[0];
      }
      if (!existing && name) {
        const r = await q('SELECT * FROM sites WHERE UPPER(name)=UPPER($1)', [name]);
        if (r.rows.length) existing = r.rows[0];
      }
      const pick = (keys, fallback) => {
        for (const k of keys) if (row[k] !== undefined && row[k] !== '') return row[k];
        return fallback;
      };
      const base = existing ? normalizeSite(existing) : {};
      const merged = {
        code: code || base.code || '', name: name || base.name,
        region: pick(['region', 'wilayah'], base.region || ''),
        treg: pick(['treg'], base.treg || ''),
        address: pick(['alamat', 'address'], base.address || ''),
        lat: pick(['lat', 'latitude'], base.lat == null ? '' : base.lat),
        lng: pick(['lng', 'lon', 'longitude'], base.lng == null ? '' : base.lng),
        boq_indoor: pick(['boq_indoor', 'indoor'], base.boq_indoor || 0),
        boq_outdoor: pick(['boq_outdoor', 'outdoor'], base.boq_outdoor || 0),
        boq_acs: pick(['boq_acs', 'acs'], base.boq_acs || 0),
        team_id: base.team_id || null,
        sort: pick(['sort', 'urutan', 'no'], base.sort || 999),
      };
      const f = siteFields(merged);
      if (existing) {
        await q(`UPDATE sites SET code=$2,name=$3,region=$4,treg=$5,address=$6,lat=$7,lng=$8,
          boq_indoor=$9,boq_outdoor=$10,boq_acs=$11,sort=$12,updated_at=now() WHERE id=$1`,
          [existing.id, f.code, f.name, f.region, f.treg, f.address, f.lat, f.lng,
           f.boq_indoor, f.boq_outdoor, f.boq_acs, f.sort]);
        updated++;
      } else {
        await q(`INSERT INTO sites (code,name,region,treg,address,lat,lng,boq_indoor,boq_outdoor,boq_acs,sort)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
          [f.code, f.name, f.region, f.treg, f.address, f.lat, f.lng, f.boq_indoor, f.boq_outdoor, f.boq_acs, f.sort]);
        created++;
      }
    } catch (e) {
      skipped++;
      if (errors.length < 10) errors.push(`Baris ${idx + 2}: ${e.message}`);
    }
  }
  return { created, updated, skipped, errors };
};
actions.exportSitesCsv = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites = await listSites(ctx.auth);
  return { filename: 'site-mps-sff-tis.csv', csv: toCsv(
    ['no', 'kode', 'nama', 'region', 'treg', 'alamat', 'lat', 'lng', 'boq_indoor', 'boq_outdoor', 'boq_acs', 'tim'],
    sites.map((s) => [s.sort, s.code, s.name, s.region, s.treg, s.address, s.lat, s.lng,
      s.boq_indoor, s.boq_outdoor, s.boq_acs, s.team_name])) };
};
actions.exportProgressCsv = async (ctx) => {
  requireUserRead(ctx.auth);
  const weights = await getWeights();
  const sites = await listSites(ctx.auth);
  return { filename: 'progres-mps-sff-tis.csv', csv: toCsv(
    ['no', 'nama', 'region', 'treg', 'persiapan_%', 'instalasi_%', 'pengujian_%', 'dokumentasi_%', 'progres_berbobot_%'],
    sites.map((s) => [s.sort, s.name, s.region, s.treg, s.prog_persiapan, s.prog_instalasi,
      s.prog_pengujian, s.prog_dokumentasi, weightedProgress(s, weights)])) };
};

actions.teams = async (ctx) => {
  requireUserRead(ctx.auth);
  const scope = scopeSiteId(ctx.auth);
  const r = scope
    ? await q('SELECT t.* FROM teams t JOIN sites s ON s.team_id=t.id WHERE s.id=$1 ORDER BY t.name ASC', [scope])
    : await q('SELECT * FROM teams ORDER BY name ASC');
  return { teams: r.rows };
};
actions.teamSave = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const name = cleanStr(ctx.body.name, 120);
  if (!name) throw new ApiError(400, 'Nama tim wajib diisi.');
  const vals = [name, cleanStr(ctx.body.leader, 100), cleanStr(ctx.body.phone, 40), cleanStr(ctx.body.notes, 500)];
  try {
    if (toInt(ctx.body.id)) {
      await q('UPDATE teams SET name=$2,leader=$3,phone=$4,notes=$5 WHERE id=$1', [toInt(ctx.body.id), ...vals]);
      return { id: toInt(ctx.body.id) };
    }
    const r = await q('INSERT INTO teams (name,leader,phone,notes) VALUES ($1,$2,$3,$4) RETURNING id', vals);
    return { id: r.rows[0].id };
  } catch (e) {
    if (String(e.message).includes('unique') || e.code === '23505') throw new ApiError(409, 'Nama tim sudah ada.');
    throw e;
  }
};
actions.teamDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  await q('DELETE FROM teams WHERE id=$1', [toInt(ctx.body.id)]);
  return { ok: true };
};

actions.targetSave = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const label = cleanStr(ctx.body.week_label, 80);
  const date = validDateOrNull(ctx.body.week_date);
  if (!label || !date) throw new ApiError(400, 'Label minggu dan tanggal target wajib diisi.');
  const vals = [label, date, clampPercent(ctx.body.target_percent), cleanStr(ctx.body.notes, 500)];
  if (toInt(ctx.body.id)) {
    await q('UPDATE weekly_targets SET week_label=$2,week_date=$3,target_percent=$4,notes=$5 WHERE id=$1',
      [toInt(ctx.body.id), ...vals]);
    return { id: toInt(ctx.body.id) };
  }
  const r = await q(`INSERT INTO weekly_targets (week_label,week_date,target_percent,notes)
    VALUES ($1,$2,$3,$4) RETURNING id`, vals);
  return { id: r.rows[0].id };
};
actions.targetDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  await q('DELETE FROM weekly_targets WHERE id=$1', [toInt(ctx.body.id)]);
  return { ok: true };
};

actions.weightsUpdate = async (ctx) => {
  requireRole(ctx.auth, ['Admin']);
  const w = {
    persiapan: Number(ctx.body.persiapan), instalasi: Number(ctx.body.instalasi),
    pengujian: Number(ctx.body.pengujian), dokumentasi: Number(ctx.body.dokumentasi),
  };
  if (Object.values(w).some((v) => !Number.isFinite(v) || v < 0)) {
    throw new ApiError(400, 'Bobot harus berupa angka 0 atau lebih.');
  }
  const total = w.persiapan + w.instalasi + w.pengujian + w.dokumentasi;
  if (Math.abs(total - 100) > 0.001) throw new ApiError(400, `Total bobot harus 100 (sekarang ${total}).`);
  await q(`INSERT INTO settings (key,value) VALUES ('weights',$1::jsonb)
    ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, [JSON.stringify(w)]);
  return { weights: w };
};

actions.users = async (ctx) => {
  requireRole(ctx.auth, ['Admin']);
  const r = await q(`SELECT u.id, u.username, u.name, u.role, u.active, u.locked_until, u.created_at, s.name AS site_name FROM users u LEFT JOIN sites s ON s.id=u.site_id ORDER BY u.username ASC`);
  return { users: r.rows };
};
actions.userSave = async (ctx) => {
  const admin = requireRole(ctx.auth, ['Admin']);
  const name = cleanStr(ctx.body.name, 100);
  const roleAlias={'Super Admin':'Admin','Operator':'Lapangan'}; const role = ROLES.includes(ctx.body.role) ? ctx.body.role : (roleAlias[ctx.body.role] || 'Viewer');
  const active = ctx.body.active !== false; let siteId=null;
  if (ctx.body.siteName && ctx.body.siteName !== 'ALL') {
    const sr = await q('SELECT id FROM sites WHERE name=$1', [ctx.body.siteName]);
    if (!sr.rows.length) {
      throw new ApiError(400, 'Site PIC "' + cleanStr(ctx.body.siteName, 120)
        + '" tidak ditemukan. Pilih site yang ada dari daftar, atau ALL bila memang akses semua site.');
    }
    siteId = sr.rows[0].id;
  }
  if (!name) throw new ApiError(400, 'Nama wajib diisi.');
  if (toInt(ctx.body.id)) {
    const id = toInt(ctx.body.id);
    if (id === admin.id && (!active || role !== 'Admin')) {
      throw new ApiError(400, 'Anda tidak dapat menonaktifkan atau menurunkan peran akun sendiri.');
    }
    if (ctx.body.password) {
      const target = await q('SELECT username FROM users WHERE id=$1', [id]);
      if (!target.rows.length) throw new ApiError(404, 'Pengguna tidak ditemukan.');
      const err = validatePassword(ctx.body.password, target.rows[0].username, role === 'Lapangan' ? 4 : 6);
      if (err) throw new ApiError(400, err);
      const { salt, hash } = hashPassword(ctx.body.password);
      await q(`UPDATE users SET name=$2,role=$3,active=$4,password_hash=$5,salt=$6,site_id=$7,
        failed_attempts=0,locked_until=NULL,updated_at=now() WHERE id=$1`,
        [id, name, role, active, hash, salt, siteId]);
      await q('DELETE FROM sessions WHERE user_id=$1', [id]);
    } else {
      await q('UPDATE users SET name=$2,role=$3,active=$4,site_id=$5,updated_at=now() WHERE id=$1', [id, name, role, active, siteId]);
    }
    return { id };
  }
  const username = cleanStr(ctx.body.username, 50).toLowerCase();
  if (!/^[a-z0-9._-]{3,50}$/.test(username)) throw new ApiError(400, 'Username 3–50 karakter: huruf kecil, angka, titik, garis bawah, atau strip.');
  if(!ctx.body.password){const ex=await q('SELECT id FROM users WHERE username=$1',[username]);if(ex.rows.length){await q('UPDATE users SET name=$2,role=$3,active=$4,site_id=$5,updated_at=now() WHERE id=$1',[ex.rows[0].id,name,role,active,siteId]);return{id:ex.rows[0].id};}} const err = validatePassword(ctx.body.password, username);
  if (err) throw new ApiError(400, err);
  const { salt, hash } = hashPassword(ctx.body.password);
  try {
    const r = await q(`INSERT INTO users (username,name,password_hash,salt,role,active,site_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (username) DO UPDATE SET name=EXCLUDED.name,password_hash=EXCLUDED.password_hash,salt=EXCLUDED.salt,role=EXCLUDED.role,active=EXCLUDED.active,site_id=EXCLUDED.site_id,failed_attempts=0,locked_until=NULL,updated_at=now() RETURNING id`, [username, name, hash, salt, role, active, siteId]);
    return { id: r.rows[0].id };
  } catch (e) {
    if (String(e.message).includes('unique') || e.code === '23505') throw new ApiError(409, 'Username sudah dipakai.');
    throw e;
  }
};
actions.userDelete = async (ctx) => {
  const admin = requireRole(ctx.auth, ['Admin']);
  const id = toInt(ctx.body.id);
  if (id === admin.id) throw new ApiError(400, 'Anda tidak dapat menghapus akun sendiri.');
  await q('DELETE FROM users WHERE id=$1', [id]);
  return { ok: true };
};

/* ---- dokumen & generator ---- */
actions.documents = async (ctx) => {
  requireUserRead(ctx.auth);
  const where = []; const params = [];
  const docScope = scopeSiteId(ctx.auth);
  if (docScope) { params.push(docScope); where.push(`d.site_id=$${params.length}`); }
  else if (toInt(ctx.body.siteId)) { params.push(toInt(ctx.body.siteId)); where.push(`d.site_id=$${params.length}`); }
  if (CATEGORIES[cleanStr(ctx.body.category, 1)]) { params.push(cleanStr(ctx.body.category, 1)); where.push(`d.category=$${params.length}`); }
  if (cleanStr(ctx.body.search, 100)) {
    params.push('%' + cleanStr(ctx.body.search, 100) + '%');
    where.push(`(d.name ILIKE $${params.length} OR s.name ILIKE $${params.length})`);
  }
  const r = await q(`SELECT d.*, s.name AS site_name FROM documents d
    JOIN sites s ON s.id=d.site_id ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
    ORDER BY d.created_at DESC LIMIT 500`, params);
  return {
    documents: r.rows.map((d) => ({ ...d, size: Number(d.size), category_label: CATEGORIES[d.category] || d.category })),
    driveConfigured: driveConfigured(), maxFileBytes: MAX_FILE_BYTES,
  };
};

function checkUploadPayload(name, base64) {
  if (!name) throw new ApiError(400, 'Nama berkas wajib ada.');
  if (!base64 || typeof base64 !== 'string') throw new ApiError(400, 'Isi berkas kosong.');
  const approxBytes = Math.floor(base64.length * 3 / 4);
  if (approxBytes > MAX_FILE_BYTES) {
    throw new ApiError(413, `Berkas terlalu besar. Maksimal ${(MAX_FILE_BYTES / 1048576).toFixed(1).replace('.', ',')} MB per berkas. Perkecil/kompres berkas terlebih dahulu.`);
  }
  return approxBytes;
}
async function saveDocument(user, site, category, name, mime, base64, folderPathOpt) {
  // driveUpload melempar pesan jelas bila Drive belum dihubungkan;
  // tidak ada fallback simpan ke Vercel/Blob/database.
  const relFolder = cleanFolderPath(folderPathOpt);
  const folderPath = relFolder ? `MPS FSS-TIS/${site.name}/${relFolder}` : `MPS FSS-TIS/${category} - ${CATEGORIES[category]}/${site.name}`;
  const up = await driveUpload(name, safeMime(mime), base64, folderPath);
  const size = Number(up.size) || Math.floor(base64.length * 3 / 4);
  const r = await q(`INSERT INTO documents (site_id,category,name,mime,size,drive_file_id,drive_url,uploaded_by,folder_path)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
    [site.id, category, safeFileName(name), safeMime(mime), size,
     cleanStr(up.fileId, 200), cleanStr(up.url, 1000), user.username, relFolder]);
  return { id: r.rows[0].id, drive_file_id: up.fileId, drive_url: up.url, name: up.name || name, size };
}
/* Kategori dari folder Files: Layout -> F, Foto -> G, selain itu kategori kiriman/I.
   Supaya unggahan Files mengisi kartu Layout/Foto dashboard. */
function uploadCategory(category, folderPath) {
  const segs = String(folderPath || '').split('/').map((x) => x.trim().toLowerCase());
  if (segs.some((x) => x.indexOf('layout') === 0)) return 'F';
  if (segs.some((x) => x.indexOf('foto') === 0)) return 'G';
  return cleanStr(category, 1).toUpperCase() || 'I';
}
actions.documentUpload = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_FIELD);
  const category = uploadCategory(ctx.body.category, ctx.body.folder_path);
  if (!CATEGORIES[category]) throw new ApiError(400, 'Kategori dokumen harus A sampai I.');
  assertSiteScope(ctx.auth, ctx.body.siteId);
  const site = await getSite(ctx.body.siteId, ctx.auth);
  const name = safeFileName(ctx.body.name);
  checkUploadPayload(name, ctx.body.base64);
  const doc = await saveDocument(user, site, category, name, ctx.body.mime, ctx.body.base64, cleanFolderPath(ctx.body.folder_path));
  return { document: doc };
};
actions.documentDownload = async (ctx) => {
  requireRead(ctx.auth);
  const r = await q('SELECT * FROM documents WHERE id=$1', [toInt(ctx.body.id)]);
  if (!r.rows.length) throw new ApiError(404, 'Dokumen tidak ditemukan.');
  const d = r.rows[0];
  assertSiteScope(ctx.auth, d.site_id);
  if (ctx.auth.kind === 'presentation' && !['F', 'G'].includes(d.category)) {
    throw new ApiError(403, 'Mode presentasi hanya untuk melihat dashboard.');
  }
  if (ctx.auth.kind === 'presentation' && ctx.auth.site_id && d.site_id !== ctx.auth.site_id) {
    throw new ApiError(403, 'Dokumen ini di luar cakupan kode presentasi.');
  }
  if (ctx.auth.kind === 'presentation' && !ctx.auth.site_id && ctx.auth.region) {
    const ds = await getSite(d.site_id, ctx.auth).catch(() => null);
    if (!ds || ds.region !== ctx.auth.region) {
      throw new ApiError(403, 'Dokumen ini di luar cakupan kode presentasi.');
    }
  }
  if (!d.drive_file_id) throw new ApiError(404, 'Berkas ini tidak memiliki rujukan penyimpanan.');
  const got = await driveCall({ op: 'download', fileId: d.drive_file_id });
  return { name: got.name || d.name, mime: safeMime(got.mime || d.mime), base64: got.base64, size: Number(d.size) };
};
actions.documentDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const r = await q('SELECT * FROM documents WHERE id=$1', [toInt(ctx.body.id)]);
  if (!r.rows.length) throw new ApiError(404, 'Dokumen tidak ditemukan.');
  const d = r.rows[0];
  if (d.drive_file_id) await driveCall({ op: 'delete', fileId: d.drive_file_id });
  await q('DELETE FROM documents WHERE id=$1', [d.id]);
  return { ok: true };
};

actions.generateBeritaAcara = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_FIELD);
  assertSiteScope(ctx.auth, ctx.body.siteId);
  const site = await getSite(ctx.body.siteId, ctx.auth);
  const weights = await getWeights();
  const mats = await q('SELECT * FROM materials WHERE site_id=$1 ORDER BY category, name', [site.id]);
  const title = cleanStr(ctx.body.title, 160) || `Berita Acara Pekerjaan FSS TIS — ${site.name}`;
  const date = validDateOrNull(ctx.body.date) || new Date().toISOString().slice(0, 10);
  const notes = cleanStr(ctx.body.notes, 2000);
  const weighted = weightedProgress(site, weights);
  const matRows = mats.rows.length ? mats.rows.map((m) =>
    `<tr><td>${escapeHtml(m.name)}</td><td>${escapeHtml(m.category)}</td><td>${m.qty_planned}</td><td>${m.qty_installed}</td><td>${escapeHtml(m.status)}</td></tr>`).join('')
    : '<tr><td colspan="5">Belum ada data material.</td></tr>';
  const html = `<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">
<title>${escapeHtml(title)}</title>
<style>body{font-family:Arial,Helvetica,sans-serif;color:#17202a;margin:40px;line-height:1.55}
h1{font-size:20px;text-align:center;margin-bottom:4px}.sub{text-align:center;color:#555;margin-bottom:28px}
table{border-collapse:collapse;width:100%;margin:12px 0 24px}th,td{border:1px solid #999;padding:7px 9px;text-align:left;font-size:14px}
th{background:#eef2f6}.sign{display:flex;gap:60px;margin-top:56px}.sign div{flex:1}.line{margin-top:72px;border-top:1px solid #333;padding-top:6px}
@media print{body{margin:18mm}}</style></head><body>
<h1>${escapeHtml(title)}</h1><div class="sub">MPS FSS-TIS · ${escapeHtml(date)}</div>
<p>Pada tanggal ${escapeHtml(date)} telah dilaksanakan pencatatan pekerjaan instalasi FSS TIS pada site berikut.</p>
<table><tr><th style="width:32%">Site</th><td>${escapeHtml(site.name)}</td></tr>
<tr><th>Region / TREG</th><td>${escapeHtml(site.region)} / ${escapeHtml(site.treg)}</td></tr>
<tr><th>Alamat</th><td>${escapeHtml(site.address || '-')}</td></tr>
<tr><th>Tim</th><td>${escapeHtml(site.team_name || '-')}</td></tr>
<tr><th>BOQ</th><td>Indoor ${site.boq_indoor} · Outdoor ${site.boq_outdoor} · ACS ${site.boq_acs}</td></tr>
<tr><th>Progres</th><td>Persiapan ${site.prog_persiapan}% · Instalasi ${site.prog_instalasi}% · Pengujian ${site.prog_pengujian}% · Dokumentasi ${site.prog_dokumentasi}% · <strong>Berbobot ${weighted}%</strong></td></tr></table>
<h2 style="font-size:16px">Material</h2>
<table><tr><th>Nama</th><th>Kategori</th><th>Rencana</th><th>Terpasang</th><th>Status</th></tr>${matRows}</table>
${notes ? `<h2 style="font-size:16px">Catatan</h2><p>${escapeHtml(notes).replace(/\n/g, '<br>')}</p>` : ''}
<p>Dokumen ini dibuat otomatis dari aplikasi MPS FSS-TIS oleh ${escapeHtml(user.name)} (${escapeHtml(user.username)}). Periksa kembali sebelum ditandatangani.</p>
<div class="sign"><div>Pihak pelaksana<div class="line">( nama &amp; tanda tangan )</div></div>
<div>Pihak penerima<div class="line">( nama &amp; tanda tangan )</div></div></div>
</body></html>`;
  const base64 = Buffer.from(html, 'utf8').toString('base64');
  const fileName = `BA-${site.name.replace(/\s+/g, '-')}-${date}.html`;
  const doc = await saveDocument(user, site, 'D', fileName, 'text/html', base64);
  return { document: doc };
};

actions.generateDataList = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_FIELD);
  const weights = await getWeights();
  if (toInt(ctx.body.siteId)) assertSiteScope(ctx.auth, ctx.body.siteId);
  let sites = await listSites(ctx.auth);
  if (toInt(ctx.body.siteId)) sites = sites.filter((s) => s.id === toInt(ctx.body.siteId));
  if (!sites.length) throw new ApiError(404, 'Site tidak ditemukan.');
  const ids = sites.map((s) => s.id);
  const mats = await q('SELECT * FROM materials WHERE site_id = ANY($1::int[]) ORDER BY site_id, category, name', [ids]);
  const bySite = {};
  mats.rows.forEach((m) => { (bySite[m.site_id] = bySite[m.site_id] || []).push(m); });
  const rows = [];
  sites.forEach((s) => {
    const list = bySite[s.id] || [null];
    list.forEach((m) => rows.push([
      s.sort, s.name, s.region, s.treg, s.address, s.boq_indoor, s.boq_outdoor, s.boq_acs,
      s.prog_persiapan, s.prog_instalasi, s.prog_pengujian, s.prog_dokumentasi,
      weightedProgress(s, weights),
      m ? m.name : '', m ? m.category : '', m ? m.qty_planned : '', m ? m.qty_installed : '', m ? m.status : '',
      m && m.category === 'CCTV' ? m.name : '', m && m.category === 'ACS' ? m.name : '',
      '', '', m ? m.notes : '',
    ]));
  });
  const csv = toCsv(['no', 'site', 'region', 'treg', 'alamat', 'boq_indoor', 'boq_outdoor', 'boq_acs',
    'persiapan_%', 'instalasi_%', 'pengujian_%', 'dokumentasi_%', 'progres_berbobot_%',
    'material', 'kategori_material', 'qty_rencana', 'qty_terpasang', 'status_material',
    'perangkat_cctv', 'perangkat_acs', 'ip_address', 'lokasi_pasang', 'catatan'], rows);
  const anchor = sites[0];
  const date = new Date().toISOString().slice(0, 10);
  const fileName = sites.length === 1
    ? `Data-List-${anchor.name.replace(/\s+/g, '-')}-${date}.csv`
    : `Data-List-Semua-Site-${date}.csv`;
  const doc = await saveDocument(user, anchor, 'E', fileName, 'text/csv',
    Buffer.from(csv, 'utf8').toString('base64'));
  return { document: doc, rows: rows.length };
};



/* ---- laporan harian PIC (gabungan portal PIC lapangan) ---- */
async function sendTelegram(text, chatOverride) {
  // chatOverride '' berarti sengaja tidak kirim: tanpa fallback grup global.
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chat = chatOverride === '' ? '' : (chatOverride || process.env.TELEGRAM_CHAT_ID);
  if (!token || !chat) return false;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    // Teks report memakai *tebal* gaya WhatsApp; Telegram perlu parse_mode.
    // Ubah ke HTML Telegram supaya bintang jadi tebal beneran, bukan literal.
    const html = String(text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/\*([^\n*]+)\*/g, '<b>$1</b>');
    const r = await fetch('https://api.telegram.org/bot' + token + '/sendMessage', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: ctrl.signal,
      body: JSON.stringify({ chat_id: chat, text: html, parse_mode: 'HTML' }) });
    clearTimeout(timer);
    if (r.ok) return true;
    // Format ditolak Telegram: kirim ulang teks polos supaya report
    // tidak pernah terhambat gara-gara format.
    const r2 = await fetch('https://api.telegram.org/bot' + token + '/sendMessage', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chat, text: String(text) }) });
    return r2.ok;
  } catch (e) { return false; }
}
// Audio azan CC0 1.0 (public domain), karya Adam-synagda, Wikimedia Commons
// "Beautiful adhan.ogg" https://commons.wikimedia.org/wiki/File:Beautiful_adhan.ogg
// Transkode MP3 resmi Commons, 2:34. Atribusi tidak wajib; dicatat di sini.
const ADHAN_AUDIO_URL = 'https://upload.wikimedia.org/wikipedia/commons/transcoded/b/b0/Beautiful_adhan.ogg/Beautiful_adhan.ogg.mp3';
// Azan khusus Subuh (ada "ash-shalatu khairun minan naum"): "Eid al-Fitr
// Fajr azan at Malmö Mosque - 19 August 2012", Islamic Center Malmö,
// CC BY 3.0 https://creativecommons.org/licenses/by/3.0
// Sumber: https://commons.wikimedia.org/wiki/File:Eid_al-Fitr_Fajr_azan_at_Malm%C3%B6_Mosque_-_19_August_2012.webm
// Audio diekstrak dari video itu ke public/azan-subuh.mp3 (atribusi wajib
// CC BY dicatat di sini dan di kolom performer pesan Telegram).
const ADHAN_FAJR_AUDIO_URL = 'https://mpsfsstis.vercel.app/azan-subuh.mp3';
function adhanAudioFor(label) {
  return label === 'Subuh'
    ? { url: ADHAN_FAJR_AUDIO_URL, title: 'Azan Subuh', performer: 'Islamic Center Malmö (CC BY 3.0)' }
    : { url: ADHAN_AUDIO_URL, title: 'Azan', performer: 'Project FSS TIS' };
}
async function sendTelegramAdhan(caption, chat, label) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token || !chat) return false;
  const audio = adhanAudioFor(label);
  try {
    const r = await fetch('https://api.telegram.org/bot' + token + '/sendAudio', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chat, audio: audio.url,
        caption: String(caption).slice(0, 1024), title: audio.title, performer: audio.performer }) });
    return r.ok;
  } catch (e) { return false; }
}
actions.boqItems = async (ctx) => {
  requireUserRead(ctx.auth);
  assertSiteScope(ctx.auth, ctx.body.site_id);
  const r = await q('SELECT * FROM boq_items WHERE site_id=$1 ORDER BY sort,id', [parseInt(ctx.body.site_id,10)]);
  return { items: r.rows };
};
actions.boqAll = async (ctx) => {
  requireUserRead(ctx.auth);
  const scope = scopeSiteId(ctx.auth);
  const r = scope
    ? await q('SELECT * FROM boq_items WHERE site_id=$1 ORDER BY site_id, sort, id', [scope])
    : await q('SELECT * FROM boq_items ORDER BY site_id, sort, id');
  return { items: r.rows };
};
actions.boqSave = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const siteId = parseInt(ctx.body.site_id, 10);
  const items = Array.isArray(ctx.body.items) ? ctx.body.items : null;
  if (!siteId || !items) throw new ApiError(400, 'Site dan daftar BoQ wajib diisi.');
  if (items.length > 500) throw new ApiError(400, 'BoQ maksimal 500 baris per site.');
  const site = await q('SELECT id FROM sites WHERE id=$1', [siteId]);
  if (!site.rows.length) throw new ApiError(404, 'Site tidak ditemukan.');
  const seen = new Set(); let weightTotal = 0;
  const rows = items.map((d, i) => {
    const name = cleanStr(d && d.name, 300);
    if (!name) throw new ApiError(400, 'Nama perangkat BoQ baris ' + (i + 1) + ' wajib diisi.');
    const key = name.toLowerCase();
    if (seen.has(key)) throw new ApiError(400, 'Nama perangkat BoQ duplikat: ' + name + '.');
    seen.add(key);
    const target = Number(d.target), weight = Number(d.weight);
    if (!Number.isFinite(target) || target < 0) throw new ApiError(400, 'Target BoQ ' + name + ' harus angka 0 atau lebih.');
    if (!Number.isFinite(weight) || weight < 0 || weight > 100) throw new ApiError(400, 'Bobot BoQ ' + name + ' harus 0 sampai 100.');
    if (!d.is_header) weightTotal += weight;
    return { number: cleanStr(d.number, 20), name, target,
      category: cleanStr(d.category, 40) || 'FSS', weight, is_header: !!d.is_header, sort: i };
  });
  if (weightTotal > 100.001) throw new ApiError(400, 'Total bobot BoQ melebihi 100 (' + Math.round(weightTotal * 100) / 100 + ').');
  // Satu statement = atomik: hapus lama + sisip baru berhasil semua atau tidak sama sekali.
  await q(`WITH del AS (DELETE FROM boq_items WHERE site_id=$1 RETURNING id),
    ins AS (INSERT INTO boq_items (site_id,number,name,target,category,weight,is_header,sort)
      SELECT $1, x.number, x.name, x.target, x.category, x.weight, x.is_header, x.sort
      FROM jsonb_to_recordset($2::jsonb) AS x(number text, name text, target double precision,
        category text, weight double precision, is_header boolean, sort int)
      RETURNING id)
    SELECT (SELECT COUNT(*) FROM del) AS deleted, (SELECT COUNT(*) FROM ins) AS inserted`,
    [siteId, JSON.stringify(rows)]);
  return { ok: true, items: rows.length };
};
actions.dailyReports = async (ctx) => {
  requireUserRead(ctx.auth);
  const scope = scopeSiteId(ctx.auth);
  const r = scope
    ? await q(`SELECT d.*, s.name AS site_name, s.region FROM daily_reports d
        JOIN sites s ON s.id=d.site_id WHERE d.site_id=$1 ORDER BY d.report_date DESC, d.id DESC LIMIT 200`, [scope])
    : await q(`SELECT d.*, s.name AS site_name, s.region FROM daily_reports d
        JOIN sites s ON s.id=d.site_id ORDER BY d.report_date DESC, d.id DESC LIMIT 200`);
  return { reports: r.rows };
};
actions.dailyReportCreate = async (ctx) => {
  requireRole(ctx.auth, CAN_FIELD);
  const b = ctx.body, siteId = parseInt(b.site_id, 10);
  if (!siteId || !cleanStr(b.activity, 2000)) throw new ApiError(400, 'Site dan aktivitas wajib diisi.');
  assertSiteScope(ctx.auth, siteId);
  const site = (await q('SELECT name, telegram_chat_id FROM sites WHERE id=$1', [siteId])).rows[0];
  if (!site) throw new ApiError(404, 'Site tidak ditemukan.');
  const date = cleanStr(b.report_date, 10) || new Date().toISOString().slice(0, 10);
  const ins = await q(`INSERT INTO daily_reports
    (site_id, report_date, pic_name, pic_phone, weather, activity, manpower, status,
     obstacle, solution, tomorrow_plan, target_date, notes, created_by, week_no, day_no, progress_total, matrix)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::jsonb) RETURNING id`,
    [siteId, date, cleanStr(b.pic_name, 120) || ctx.auth.user.name, cleanStr(b.pic_phone, 40),
     cleanStr(b.weather, 40), cleanStr(b.activity, 2000), Math.max(0, parseInt(b.manpower, 10) || 0),
     cleanStr(b.status, 40) || 'On Track', cleanStr(b.obstacle, 2000), cleanStr(b.solution, 2000),
     cleanStr(b.tomorrow_plan, 2000), cleanStr(b.target_date, 10) || null,
     cleanStr(b.notes, 2000), ctx.auth.user.username, Math.max(1,parseInt(b.week_no,10)||1), Math.max(1,parseInt(b.day_no,10)||1), Number(b.progress_total)||0, JSON.stringify(b.matrix||{})]);
  // Teks lengkap format PIC dikirim sekali saat simpan (perintah CEO Armend
  // 28 Dec 2026: report otomatis terkirim sekali, tanpa klik kedua).
  const text = cleanStr(b.report_text, 4000) || ('LAPORAN HARIAN FSS TIS\nSite: ' + site.name + '\nTanggal: ' + date +
    '\nPIC: ' + (cleanStr(b.pic_name, 120) || ctx.auth.user.name) +
    '\nAktivitas: ' + cleanStr(b.activity, 500) + '\nManpower: ' + (parseInt(b.manpower, 10) || 0) +
    '\nStatus: ' + (cleanStr(b.status, 40) || 'On Track') +
    (cleanStr(b.obstacle, 500) ? '\nKendala: ' + cleanStr(b.obstacle, 500) : '') +
    (cleanStr(b.tomorrow_plan, 500) ? '\nRencana besok: ' + cleanStr(b.tomorrow_plan, 500) : ''));
  // Site tanpa alamat grup sendiri jatuh ke grup proyek global, supaya
  // report PIC semua site sampai ke grup (perintah CEO Armend 28 Dec 2026).
  // Keputusan CEO Armend 28 Dec 2026: tombol manual saja. Simpan tidak
  // mengirim; PIC menekan Kirim Bot Telegram sekali untuk mengirim.
  const chat = site.telegram_chat_id || await telegramGroupChatId();
  return { ok: true, id: ins.rows[0].id, telegram_sent: false,
    telegram_configured: !!(process.env.TELEGRAM_BOT_TOKEN && chat) };
};
actions.dailyReportUpdate = async (ctx) => {
  requireRole(ctx.auth, CAN_FIELD);
  const b = ctx.body, id = parseInt(b.id, 10);
  if (!id || !cleanStr(b.activity, 2000)) throw new ApiError(400, 'Laporan dan aktivitas wajib diisi.');
  const existingReport = await q('SELECT site_id FROM daily_reports WHERE id=$1', [id]);
  if (!existingReport.rows.length) throw new ApiError(404, 'Laporan tidak ditemukan.');
  assertSiteScope(ctx.auth, existingReport.rows[0].site_id);
  if (b.site_id) assertSiteScope(ctx.auth, b.site_id);
  const r = await q(`UPDATE daily_reports SET report_date=$2, week_no=$3, day_no=$4, pic_name=$5,
      manpower=$6, activity=$7, tomorrow_plan=$8, obstacle=$9, solution=$10,
      progress_total=$11, matrix=$12::jsonb WHERE id=$1 RETURNING id`,
    [id, cleanStr(b.report_date, 10) || new Date().toISOString().slice(0, 10),
     Math.max(1, parseInt(b.week_no, 10) || 1), Math.max(1, parseInt(b.day_no, 10) || 1),
     cleanStr(b.pic_name, 120) || ctx.auth.user.name, Math.max(0, parseInt(b.manpower, 10) || 0),
     cleanStr(b.activity, 2000), cleanStr(b.tomorrow_plan, 2000), cleanStr(b.obstacle, 2000),
     cleanStr(b.solution, 2000), Number(b.progress_total) || 0, JSON.stringify(b.matrix || {})]);
  if (!r.rows.length) throw new ApiError(404, 'Laporan tidak ditemukan.');
  return { ok: true, id };
};
actions.telegramSend = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_FIELD);
  const text = cleanStr(ctx.body.text, 4000);
  if (!text) throw new ApiError(400, 'Teks laporan kosong.');
  const siteName = cleanStr(ctx.body.site_name, 120);
  if (!siteName) throw new ApiError(400, 'Site wajib dipilih untuk mengirim laporan.');
  const site = (await q('SELECT id, telegram_chat_id FROM sites WHERE name=$1', [siteName])).rows[0];
  if (!site) throw new ApiError(400, 'Site tidak ditemukan. Pilih site yang ada dari daftar.');
  assertSiteScope(ctx.auth, site.id);
  const chat = site.telegram_chat_id || await telegramGroupChatId();
  if (!process.env.TELEGRAM_BOT_TOKEN || !chat) {
    throw new ApiError(400, 'Alamat grup Telegram site ini belum terisi, jadi belum bisa kirim. Minta administrator mengisinya.');
  }
  // Anti-dobel di server: laporan site ini yang baru saja tersimpan dan
  // sudah otomatis terkirim tidak dikirim kedua kali lewat tombol manual.
  const recent = await q(`SELECT activity FROM daily_reports
    WHERE site_id=$1 AND telegram_sent=TRUE AND created_at > now() - interval '15 minutes'
    ORDER BY id DESC LIMIT 1`, [site.id]);
  if (recent.rows.length && recent.rows[0].activity && text.includes(recent.rows[0].activity)) {
    return { ok: true, deduped: true };
  }
  const sent = await sendTelegram(text, chat);
  if (!sent) throw new ApiError(502, 'Telegram menolak kiriman, cek alamat grup dan bot sudah jadi anggota grup.');
  await q(`UPDATE daily_reports SET telegram_sent=TRUE WHERE id=(
    SELECT id FROM daily_reports WHERE site_id=$1 ORDER BY id DESC LIMIT 1)`, [site.id]);
  return { ok: true };
};
actions.dailyReportDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  await q('DELETE FROM daily_reports WHERE id=$1', [parseInt(ctx.body.id, 10)]);
  return { ok: true };
};

/* ---- simulasi project FSS (data contoh, bisa dikosongkan lagi) ---- */
actions.simulationSeed = async (ctx) => {
  const user = requireRole(ctx.auth, ['Admin']);
  const sites = await listSites();
  const sim = await q(`SELECT value FROM settings WHERE key='simulation'`);
  const alreadySimulation = Boolean(sim.rows.length && sim.rows[0].value === true);
  if (!alreadySimulation) {
    const realSite = sites.some((s) => s.boq_indoor || s.boq_outdoor || s.boq_acs ||
      s.prog_persiapan || s.prog_instalasi || s.prog_pengujian || s.prog_dokumentasi ||
      (s.team_name && !s.team_name.startsWith('[SIMULASI]')));
    const realRows = await q(`SELECT
      (SELECT COUNT(*) FROM boq_items WHERE name NOT LIKE '[SIMULASI]%') +
      (SELECT COUNT(*) FROM materials WHERE notes NOT LIKE '[SIMULASI]%') +
      (SELECT COUNT(*) FROM weekly_progress WHERE updated_by <> '[SIMULASI]') +
      (SELECT COUNT(*) FROM material_matrix WHERE updated_by <> '[SIMULASI]') +
      (SELECT COUNT(*) FROM doc_checklist WHERE updated_by <> '[SIMULASI]') +
      (SELECT COUNT(*) FROM tasks WHERE title NOT LIKE '[SIMULASI]%' AND notes NOT LIKE '[SIMULASI]%') +
      (SELECT COUNT(*) FROM snapshots WHERE week_label NOT LIKE '[SIMULASI]%') +
      (SELECT COUNT(*) FROM weekly_notes WHERE week_label NOT LIKE '[SIMULASI]%' AND content NOT LIKE '[SIMULASI]%') AS n`);
    if (realSite || Number(realRows.rows[0].n) > 0) {
      throw new ApiError(409, 'Simulasi tidak diisi: data nyata sudah ada. Kosongkan data nyata dulu atau batalkan, supaya tidak tertimpa data contoh.');
    }
  }
  const teamNames = ['[SIMULASI] Tim FSS Jakarta', '[SIMULASI] Tim FSS Jawa',
    '[SIMULASI] Tim FSS Sumatera', '[SIMULASI] Tim FSS Kalimantan-Sulawesi-Nusra'];
  const teamIds = [];
  for (const name of teamNames) {
    const ex = await q('SELECT id FROM teams WHERE name=$1', [name]);
    if (ex.rows.length) { teamIds.push(ex.rows[0].id); continue; }
    const r = await q(`INSERT INTO teams (name, leader, phone, notes) VALUES ($1,'Ketua tim simulasi','','Anggota simulasi') RETURNING id`, [name]);
    teamIds.push(r.rows[0].id);
  }
  const teamFor = (region) => region === 'JAKARTA' ? teamIds[0]
    : ['JAWA BARAT','JAWA TENGAH','JAWA TIMUR'].includes(region) ? teamIds[1]
    : region === 'SUMATERA' ? teamIds[2] : teamIds[3];
  const clamp = (v) => Math.max(0, Math.min(100, Math.round(v)));
  const seededSiteIds = [];
  for (const site of sites) {
    // Site yang sudah dialihkan ke tim nyata tidak disentuh seed ulang.
    if (site.team_name && !site.team_name.startsWith('[SIMULASI]')) continue;
    seededSiteIds.push(site.id);
    const base = 92 - site.sort * 2.4 + (site.sort % 5) * 3;
    const persiapan = clamp(base + 18), instalasi = clamp(base), pengujian = clamp(base - 22), dokumentasi = clamp(base - 38);
    const indoor = 6 + (site.sort % 7), outdoor = 2 + (site.sort % 4), acs = 1 + (site.sort % 3);
    await q(`UPDATE sites SET team_id=$2, boq_indoor=$3, boq_outdoor=$4, boq_acs=$5,
      prog_persiapan=$6, prog_instalasi=$7, prog_pengujian=$8, prog_dokumentasi=$9, updated_at=now() WHERE id=$1`,
      [site.id, teamFor(site.region), indoor, outdoor, acs, persiapan, instalasi, pengujian, dokumentasi]);
    await q(`DELETE FROM materials WHERE site_id=$1 AND notes LIKE '[SIMULASI]%'`, [site.id]);
    const mats = [
      ['Panel kontrol FSS', 1, instalasi > 30 ? 1 : 0, instalasi > 70 ? 'Teruji' : instalasi > 30 ? 'Terpasang' : 'Tiba di site'],
      ['Detektor asap', indoor + outdoor, Math.round((indoor + outdoor) * instalasi / 100), instalasi > 70 ? 'Terpasang' : 'Dalam pengiriman'],
      ['Tabung gas inert', acs + 1, Math.round((acs + 1) * instalasi / 100), instalasi > 50 ? 'Tiba di site' : 'Belum datang'],
      ['Nozzle dan pipa distribusi', indoor, Math.round(indoor * instalasi / 100), instalasi > 70 ? 'Terpasang' : 'Dalam pengiriman'],
    ];
    for (const m of mats) {
      await q(`INSERT INTO materials (site_id,name,category,qty_planned,qty_installed,status,notes,updated_by)
        VALUES ($1,$2,'Lainnya',$3,$4,$5,'[SIMULASI] Data contoh project FSS',$6)`,
        [site.id, m[0], m[1], m[2], m[3], user.username]);
    }
    await q(`DELETE FROM boq_items WHERE site_id=$1 AND name LIKE '[SIMULASI]%'`, [site.id]);
    const boqSim = [
      ['A','[SIMULASI] FIRE SUPPRESSION SYSTEM (FSS TIS)',0,'FSS',0,true],
      ['1','[SIMULASI] Panel kontrol FSS',1,'FSS',25,false],
      ['2','[SIMULASI] Detektor asap',indoor+outdoor,'FSS',30,false],
      ['3','[SIMULASI] Tabung gas inert',acs+1,'FSS',25,false],
      ['4','[SIMULASI] Nozzle dan pipa distribusi',indoor,'FSS',20,false],
    ];
    for (let i=0;i<boqSim.length;i++){ const b=boqSim[i];
      await q(`INSERT INTO boq_items (site_id,number,name,target,category,weight,is_header,sort) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [site.id,b[0],b[1],b[2],b[3],b[4],b[5],i]); }
    await q(`DELETE FROM tasks WHERE site_id=$1 AND title LIKE '[SIMULASI]%'`, [site.id]);
    const start = new Date(Date.UTC(2026, 10, 2 + (site.sort % 20)));
    const end = new Date(start.getTime() + 45 * 864e5);
    const iso = (d) => d.toISOString().slice(0, 10);
    await q(`INSERT INTO tasks (site_id,team_id,title,phase,planned_start,planned_end,actual_start,progress,notes)
      VALUES ($1,$2,$3,'Instalasi',$4,$5,$4,$6,'[SIMULASI] Jadwal contoh instalasi FSS')`,
      [site.id, teamFor(site.region), '[SIMULASI] Instalasi FSS ' + site.name, iso(start), iso(end), instalasi]);
    // Baris menu duplicate bertanda updated_by '[SIMULASI]' supaya clear bisa
    // membersihkannya tanpa menyentuh baris nyata. Sel yang sudah diisi nyata
    // (konflik unik) dibiarkan: DO NOTHING, tidak ditimpa.
    await q(`INSERT INTO weekly_progress (site_id,week_no,actual,updated_by,updated_at)
      VALUES ($1,6,$2,'[SIMULASI]',now()) ON CONFLICT (site_id,week_no) DO NOTHING`,
      [site.id, instalasi]);
    for (const itemName of ['Panel kontrol FSS', 'Detektor asap', 'Tabung gas inert', 'Nozzle dan pipa distribusi']) {
      await q(`INSERT INTO material_items (name) VALUES ($1) ON CONFLICT (name) DO NOTHING`, [itemName]);
      await q(`INSERT INTO material_matrix (item_name,site_id,status,updated_by,updated_at)
        VALUES ($1,$2,$3,'[SIMULASI]',now()) ON CONFLICT (item_name,site_id) DO NOTHING`,
        [itemName, site.id, instalasi > 70 ? 'OK' : instalasi > 30 ? 'OTW' : 'PRS']);
    }
    await q(`INSERT INTO doc_checklist (site_id,group_code,doc_name,status,updated_by,updated_at)
      VALUES ($1,'A','JPP',$2,'[SIMULASI]',now()) ON CONFLICT (site_id,group_code,doc_name) DO NOTHING`,
      [site.id, dokumentasi > 50 ? 'OK' : 'PRS']);
  }
  await q(`DELETE FROM weekly_targets WHERE week_label LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM snapshots WHERE week_label LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM weekly_notes WHERE week_label LIKE '[SIMULASI]%'`);
  const targets = [5, 15, 28, 42, 57, 72, 86, 100];
  for (let i = 0; i < targets.length; i++) {
    const d = new Date(Date.UTC(2026, 10, 9 + i * 7));
    await q(`INSERT INTO weekly_targets (week_label,week_date,target_percent,notes) VALUES ($1,$2,$3,'[SIMULASI]')`,
      ['[SIMULASI] Minggu ' + (i + 1), d.toISOString().slice(0, 10), targets[i]]);
    if (i < 6) {
      await q(`INSERT INTO snapshots (week_label,week_date,planned_percent,actual_percent,notes,created_by)
        VALUES ($1,$2,$3,$4,'[SIMULASI] Snapshot contoh',$5)`,
        ['[SIMULASI] Minggu ' + (i + 1), d.toISOString().slice(0, 10), targets[i], Math.max(0, targets[i] - 4 + i), user.username]);
    }
  }
  for (const note of ['[SIMULASI] Material panel dan detektor mulai tiba di site Jakarta dan Jawa.',
    '[SIMULASI] Pengujian di site awal berjalan, dokumentasi menyusul.',
    '[SIMULASI] Kendala contoh: penjadwalan akses ruang perangkat di beberapa STO.']) {
    await q(`INSERT INTO weekly_notes (week_label,content,created_by) VALUES ('[SIMULASI] Catatan mingguan',$1,$2)`, [note, user.username]);
  }
  await q(`INSERT INTO settings (key,value) VALUES ('simulation','true'::jsonb)
    ON CONFLICT (key) DO UPDATE SET value='true'::jsonb`);
  await q(`INSERT INTO settings (key,value) VALUES ('simulation_site_ids',$1::jsonb)
    ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, [JSON.stringify(seededSiteIds)]);
  return { ok: true, sites: seededSiteIds.length };
};
actions.simulationClear = async (ctx) => {
  requireRole(ctx.auth, ['Admin']);
  // Hanya baris bertanda simulasi yang dihapus; baris nyata tidak disentuh.
  await q(`DELETE FROM materials WHERE notes LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM boq_items WHERE name LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM tasks WHERE title LIKE '[SIMULASI]%' OR notes LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM weekly_progress WHERE updated_by='[SIMULASI]'`);
  await q(`DELETE FROM material_matrix WHERE updated_by='[SIMULASI]'`);
  await q(`DELETE FROM doc_checklist WHERE updated_by='[SIMULASI]'`);
  await q(`DELETE FROM weekly_targets WHERE week_label LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM snapshots WHERE week_label LIKE '[SIMULASI]%'`);
  await q(`DELETE FROM weekly_notes WHERE week_label LIKE '[SIMULASI]%' OR content LIKE '[SIMULASI]%'`);
  const simTeams = await q(`SELECT id FROM teams WHERE name LIKE '[SIMULASI]%'`);
  const simTeamIds = simTeams.rows.map((r) => r.id);
  if (simTeamIds.length) {
    // Hanya site yang tercatat saat seed DAN masih memakai tim simulasi yang
    // dikosongkan. Site yang dialihkan ke tim nyata tidak disentuh. Seed lama
    // tanpa catatan: cadangan perilaku lama (semua site tim simulasi).
    const rec = await q(`SELECT value FROM settings WHERE key='simulation_site_ids'`);
    const recorded = rec.rows.length && Array.isArray(rec.rows[0].value) ? rec.rows[0].value.map(toInt).filter(Boolean) : null;
    if (recorded && recorded.length) {
      await q(`UPDATE sites SET team_id=NULL, boq_indoor=0, boq_outdoor=0, boq_acs=0,
        prog_persiapan=0, prog_instalasi=0, prog_pengujian=0, prog_dokumentasi=0, updated_at=now()
        WHERE team_id = ANY($1::int[]) AND id = ANY($2::int[])`, [simTeamIds, recorded]);
    } else {
      await q(`UPDATE sites SET team_id=NULL, boq_indoor=0, boq_outdoor=0, boq_acs=0,
        prog_persiapan=0, prog_instalasi=0, prog_pengujian=0, prog_dokumentasi=0, updated_at=now()
        WHERE team_id = ANY($1::int[])`, [simTeamIds]);
    }
  }
  await q(`DELETE FROM teams WHERE name LIKE '[SIMULASI]%'`);
  await q(`INSERT INTO settings (key,value) VALUES ('simulation','false'::jsonb)
    ON CONFLICT (key) DO UPDATE SET value='false'::jsonb`);
  await q(`DELETE FROM settings WHERE key='simulation_site_ids'`);
  return { ok: true };
};

/* ---- monitoring: progres, material, matriks ---- */
actions.progressUpdate = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_FIELD);
  assertSiteScope(ctx.auth, ctx.body.siteId);
  const site = await getSite(ctx.body.siteId, ctx.auth);
  const next = {
    prog_persiapan: clampPercent(ctx.body.prog_persiapan),
    prog_instalasi: clampPercent(ctx.body.prog_instalasi),
    prog_pengujian: clampPercent(ctx.body.prog_pengujian),
    prog_dokumentasi: clampPercent(ctx.body.prog_dokumentasi),
  };
  const prev = {
    prog_persiapan: site.prog_persiapan, prog_instalasi: site.prog_instalasi,
    prog_pengujian: site.prog_pengujian, prog_dokumentasi: site.prog_dokumentasi,
  };
  await q(`UPDATE sites SET prog_persiapan=$2,prog_instalasi=$3,prog_pengujian=$4,
    prog_dokumentasi=$5,updated_at=now() WHERE id=$1`,
    [site.id, next.prog_persiapan, next.prog_instalasi, next.prog_pengujian, next.prog_dokumentasi]);
  await q(`INSERT INTO progress_history (site_id,username,old_values,new_values,note)
    VALUES ($1,$2,$3::jsonb,$4::jsonb,$5)`,
    [site.id, user.username, JSON.stringify(prev), JSON.stringify(next), cleanStr(ctx.body.note, 500)]);
  const weights = await getWeights();
  const updated = await getSite(site.id, ctx.auth);
  return { site: { ...updated, weighted: weightedProgress(updated, weights) } };
};
actions.progressHistory = async (ctx) => {
  requireUserRead(ctx.auth);
  const params = []; let where = '';
  const histScope = scopeSiteId(ctx.auth);
  if (histScope) { params.push(histScope); where = 'WHERE h.site_id=$1'; }
  else if (toInt(ctx.body.siteId)) { params.push(toInt(ctx.body.siteId)); where = 'WHERE h.site_id=$1'; }
  const r = await q(`SELECT h.*, s.name AS site_name FROM progress_history h
    JOIN sites s ON s.id=h.site_id ${where} ORDER BY h.created_at DESC LIMIT 200`, params);
  return { history: r.rows.map((h) => ({
    ...h,
    old_values: typeof h.old_values === 'string' ? JSON.parse(h.old_values) : h.old_values,
    new_values: typeof h.new_values === 'string' ? JSON.parse(h.new_values) : h.new_values,
  })) };
};

actions.materials = async (ctx) => {
  requireUserRead(ctx.auth);
  const params = []; let where = '';
  const matScope = scopeSiteId(ctx.auth);
  if (matScope) { params.push(matScope); where = 'WHERE m.site_id=$1'; }
  else if (toInt(ctx.body.siteId)) { params.push(toInt(ctx.body.siteId)); where = 'WHERE m.site_id=$1'; }
  const r = await q(`SELECT m.*, s.name AS site_name FROM materials m
    JOIN sites s ON s.id=m.site_id ${where} ORDER BY s.sort, m.category, m.name LIMIT 1000`, params);
  return { materials: r.rows };
};
actions.materialSave = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_FIELD);
  assertSiteScope(ctx.auth, ctx.body.siteId);
  if (toInt(ctx.body.id)) {
    const exMat = await q('SELECT site_id FROM materials WHERE id=$1', [toInt(ctx.body.id)]);
    if (exMat.rows.length) assertSiteScope(ctx.auth, exMat.rows[0].site_id);
  }
  const site = await getSite(ctx.body.siteId, ctx.auth);
  const name = cleanStr(ctx.body.name, 160);
  if (!name) throw new ApiError(400, 'Nama material wajib diisi.');
  const category = MATERIAL_CATEGORIES.includes(ctx.body.category) ? ctx.body.category : 'Lainnya';
  const status = MATERIAL_STATUSES.includes(ctx.body.status) ? ctx.body.status : MATERIAL_STATUSES[0];
  const vals = [site.id, name, category, Math.max(0, toInt(ctx.body.qty_planned)),
    Math.max(0, toInt(ctx.body.qty_installed)), status, cleanStr(ctx.body.notes, 500), user.username];
  if (toInt(ctx.body.id)) {
    await q(`UPDATE materials SET site_id=$2,name=$3,category=$4,qty_planned=$5,qty_installed=$6,
      status=$7,notes=$8,updated_by=$9,updated_at=now() WHERE id=$1`, [toInt(ctx.body.id), ...vals]);
    return { id: toInt(ctx.body.id) };
  }
  const r = await q(`INSERT INTO materials (site_id,name,category,qty_planned,qty_installed,status,notes,updated_by)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, vals);
  return { id: r.rows[0].id };
};
actions.materialDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_FIELD);
  const exMat = await q('SELECT site_id FROM materials WHERE id=$1', [toInt(ctx.body.id)]);
  if (exMat.rows.length) assertSiteScope(ctx.auth, exMat.rows[0].site_id);
  await q('DELETE FROM materials WHERE id=$1', [toInt(ctx.body.id)]);
  return { ok: true };
};
actions.documentMatrix = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites = await listSites(ctx.auth);
  const scope = scopeSiteId(ctx.auth);
  const d = scope
    ? await q(`SELECT site_id, category, COUNT(*)::int AS n FROM documents WHERE site_id=$1 GROUP BY site_id, category`, [scope])
    : await q(`SELECT site_id, category, COUNT(*)::int AS n FROM documents GROUP BY site_id, category`);
  const matrix = {};
  d.rows.forEach((row) => {
    if (!matrix[row.site_id]) matrix[row.site_id] = {};
    matrix[row.site_id][row.category] = row.n;
  });
  return { sites, matrix, categories: CATEGORIES };
};

/* ---- snapshot & catatan mingguan ---- */
actions.snapshotSave = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_MANAGE);
  const label = cleanStr(ctx.body.week_label, 80);
  const date = validDateOrNull(ctx.body.week_date);
  if (!label || !date) throw new ApiError(400, 'Label minggu dan tanggal snapshot wajib diisi.');
  let actual = ctx.body.actual_percent;
  if (actual === '' || actual == null) {
    const weights = await getWeights();
    const sites = await listSites(ctx.auth);
    actual = sites.length
      ? Math.round((sites.reduce((a, s) => a + weightedProgress(s, weights), 0) / sites.length) * 100) / 100 : 0;
  }
  const vals = [label, date, clampPercent(ctx.body.planned_percent), clampPercent(actual),
    cleanStr(ctx.body.notes, 1000), user.username];
  if (toInt(ctx.body.id)) {
    await q(`UPDATE snapshots SET week_label=$2,week_date=$3,planned_percent=$4,actual_percent=$5,notes=$6 WHERE id=$1`,
      [toInt(ctx.body.id), ...vals.slice(0, 5)]);
    return { id: toInt(ctx.body.id) };
  }
  const r = await q(`INSERT INTO snapshots (week_label,week_date,planned_percent,actual_percent,notes,created_by)
    VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, vals);
  return { id: r.rows[0].id };
};
actions.snapshotDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  await q('DELETE FROM snapshots WHERE id=$1', [toInt(ctx.body.id)]);
  return { ok: true };
};
actions.weeklyNoteSave = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_MANAGE);
  const content = cleanStr(ctx.body.content, 4000);
  if (!content) throw new ApiError(400, 'Isi catatan wajib diisi.');
  if (toInt(ctx.body.id)) {
    await q('UPDATE weekly_notes SET week_label=$2,content=$3 WHERE id=$1',
      [toInt(ctx.body.id), cleanStr(ctx.body.week_label, 80), content]);
    return { id: toInt(ctx.body.id) };
  }
  const r = await q(`INSERT INTO weekly_notes (week_label,content,created_by) VALUES ($1,$2,$3) RETURNING id`,
    [cleanStr(ctx.body.week_label, 80), content, user.username]);
  return { id: r.rows[0].id };
};
actions.weeklyNoteDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  await q('DELETE FROM weekly_notes WHERE id=$1', [toInt(ctx.body.id)]);
  return { ok: true };
};

/* ---- mode presentasi ---- */
actions.presentationCreate = async (ctx) => {
  const user = requireRole(ctx.auth, CAN_MANAGE);
  const hours = Math.min(24 * 30, Math.max(1, Number(ctx.body.hours) || 24));
  const scopeSiteId = toInt(ctx.body.siteId) || null;
  const scopeRegion = scopeSiteId ? '' : cleanStr(ctx.body.region, 80);
  if (scopeSiteId) await getSite(scopeSiteId);
  if (scopeRegion) {
    const rr = await q('SELECT COUNT(*)::int AS n FROM sites WHERE region=$1', [scopeRegion]);
    if (!rr.rows[0].n) throw new ApiError(400, 'Region presentasi tidak ditemukan.');
  }
  const code = crypto.randomBytes(9).toString('base64url').replace(/[-_]/g, '').slice(0, 12).toUpperCase();
  const expires = new Date(Date.now() + hours * 3600 * 1000);
  const r = await q(`INSERT INTO presentation_codes (code_hash,label,expires_at,created_by,site_id,region)
    VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, label, expires_at, active, created_at, site_id, region`,
    [sha256(code), cleanStr(ctx.body.label, 100), expires.toISOString(), user.username, scopeSiteId, scopeRegion]);
  // Kode asli hanya ditampilkan sekali ini; database hanya menyimpan hash-nya.
  return { code, presentation: r.rows[0] };
};
actions.presentationList = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const r = await q(`SELECT p.id,p.label,p.expires_at,p.active,p.created_by,p.created_at,p.last_used_at,
      p.site_id,p.region,s.name AS site_name
    FROM presentation_codes p LEFT JOIN sites s ON s.id=p.site_id
    ORDER BY p.created_at DESC LIMIT 50`);
  return { presentations: r.rows };
};
actions.presentationDeactivate = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const id = toInt(ctx.body.id);
  await q('UPDATE presentation_codes SET active=FALSE WHERE id=$1', [id]);
  await q('DELETE FROM sessions WHERE presentation_id=$1', [id]);
  return { ok: true };
};
actions.presentationLogin = async (ctx) => {
  const code = cleanStr(ctx.body.code, 40).toUpperCase();
  const r = await q('SELECT * FROM presentation_codes WHERE code_hash=$1', [sha256(code)]);
  if (!r.rows.length || !r.rows[0].active || new Date(r.rows[0].expires_at).getTime() < Date.now()) {
    throw new ApiError(401, 'Kode presentasi tidak berlaku atau sudah kedaluwarsa.');
  }
  await q('UPDATE presentation_codes SET last_used_at=now() WHERE id=$1', [r.rows[0].id]);
  await createSession(ctx.res, ctx.req, null, 'presentation', r.rows[0].id);
  return { presentation: true, expires_at: r.rows[0].expires_at, site_id: r.rows[0].site_id || null, region: r.rows[0].region || '' };
};

/* ---- timeplan ---- */
function normalizeTask(t) {
  return {
    ...t, progress: Number(t.progress) || 0,
    planned_start: dateStr(t.planned_start), planned_end: dateStr(t.planned_end),
    actual_start: dateStr(t.actual_start), actual_end: dateStr(t.actual_end),
  };
}
actions.tasks = async (ctx) => {
  requireUserRead(ctx.auth);
  const scope = scopeSiteId(ctx.auth);
  const r = scope
    ? await q(`SELECT t.*, s.name AS site_name, tm.name AS team_name FROM tasks t
        LEFT JOIN sites s ON s.id=t.site_id LEFT JOIN teams tm ON tm.id=t.team_id
        WHERE t.site_id=$1 ORDER BY t.planned_start ASC NULLS LAST, t.id ASC LIMIT 1000`, [scope])
    : await q(`SELECT t.*, s.name AS site_name, tm.name AS team_name FROM tasks t
        LEFT JOIN sites s ON s.id=t.site_id LEFT JOIN teams tm ON tm.id=t.team_id
        ORDER BY t.planned_start ASC NULLS LAST, t.id ASC LIMIT 1000`);
  return { tasks: r.rows.map(normalizeTask) };
};
actions.taskSave = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const title = cleanStr(ctx.body.title, 200);
  if (!title) throw new ApiError(400, 'Judul tugas wajib diisi.');
  const vals = [
    toInt(ctx.body.site_id) || null, toInt(ctx.body.team_id) || null, title,
    cleanStr(ctx.body.phase, 80), validDateOrNull(ctx.body.planned_start),
    validDateOrNull(ctx.body.planned_end), validDateOrNull(ctx.body.actual_start),
    validDateOrNull(ctx.body.actual_end), clampPercent(ctx.body.progress),
    cleanStr(ctx.body.notes, 1000),
    ['Selesai', 'Berjalan', 'Terlambat', 'Belum mulai', 'Ditunda'].includes(ctx.body.status)
      ? ctx.body.status : '',
  ];
  if (vals[4] && vals[5] && vals[5] < vals[4]) throw new ApiError(400, 'Tanggal rencana selesai tidak boleh sebelum mulai.');
  if (toInt(ctx.body.id)) {
    await q(`UPDATE tasks SET site_id=$2,team_id=$3,title=$4,phase=$5,planned_start=$6,planned_end=$7,
      actual_start=$8,actual_end=$9,progress=$10,notes=$11,status=$12,updated_at=now() WHERE id=$1`,
      [toInt(ctx.body.id), ...vals]); // vals kini 11 nilai: $2..$12 lengkap
    return { id: toInt(ctx.body.id) };
  }
  const r = await q(`INSERT INTO tasks (site_id,team_id,title,phase,planned_start,planned_end,
    actual_start,actual_end,progress,notes,status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, vals);
  return { id: r.rows[0].id };
};
actions.taskDelete = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  await q('DELETE FROM tasks WHERE id=$1', [toInt(ctx.body.id)]);
  return { ok: true };
};
actions.exportTasksCsv = async (ctx) => {
  requireUserRead(ctx.auth);
  const { tasks } = await actions.tasks(ctx);
  return { filename: 'timeplan-mps-sff-tis.csv', csv: toCsv(
    ['tugas', 'site', 'tim', 'fase', 'rencana_mulai', 'rencana_selesai', 'aktual_mulai', 'aktual_selesai', 'progres_%', 'catatan'],
    tasks.map((t) => [t.title, t.site_name || '', t.team_name || '', t.phase, t.planned_start,
      t.planned_end, t.actual_start, t.actual_end, t.progress, t.notes])) };
};


/* ---- duplicate menu mps-cmm (nama/data tetap FSS TIS) ---- */
function targets16(v){const a=Array.isArray(v)?v:[];return Array.from({length:16},(_,i)=>clampPercent(a[i]));}
actions.masterdataData = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites = await listSites(ctx.auth);
  const scope = scopeSiteId(ctx.auth);
  const teams = (await actions.teams(ctx)).teams;
  const wp = (scope
    ? await q('SELECT * FROM weekly_progress WHERE site_id=$1 ORDER BY site_id, week_no', [scope])
    : await q('SELECT * FROM weekly_progress ORDER BY site_id, week_no')).rows;
  const hist = (scope
    ? await q(`SELECT h.*, s.name AS site_name FROM weekly_progress_history h JOIN sites s ON s.id=h.site_id WHERE h.site_id=$1 ORDER BY h.created_at DESC LIMIT 200`, [scope])
    : await q(`SELECT h.*, s.name AS site_name FROM weekly_progress_history h JOIN sites s ON s.id=h.site_id ORDER BY h.created_at DESC LIMIT 200`)).rows;
  let users = [];
  if (ctx.auth.user.role === 'Admin') users = (await actions.users(ctx)).users;
  const targets=(await q('SELECT * FROM weekly_targets ORDER BY week_date,id')).rows.map(t=>({...t,week_date:dateStr(t.week_date),target_percent:Number(t.target_percent)}));
  return { sites, teams, weeklyProgress: wp, history: hist, users, targets, weights: await getWeights() };
};
actions.siteSaveFull = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const b = ctx.body, name = cleanStr(b.name,120);
  if (!name) throw new ApiError(400,'Nama site wajib diisi.');
  const vals=[name, cleanStr(b.area,80), cleanStr(b.region,80), toInt(b.team_id)||null,
    cleanStr(b.personnel,2000), b.target_mode==='per_minggu'?'per_minggu':'kumulatif', JSON.stringify(targets16(b.weekly_targets))];
  try{
    if (toInt(b.id)) {
      await q(`UPDATE sites SET name=$2,area=$3,region=$4,team_id=$5,personnel=$6,target_mode=$7,weekly_targets=$8::jsonb,updated_at=now() WHERE id=$1`,[toInt(b.id),...vals]);
      return { site: await getSite(b.id, ctx.auth) };
    }
    const mx = await q('SELECT COALESCE(MAX(sort),0)::int AS m FROM sites');
    const r = await q(`INSERT INTO sites (name,area,region,team_id,personnel,target_mode,weekly_targets,sort) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8) RETURNING id`,[...vals,mx.rows[0].m+1]);
    return { site: await getSite(r.rows[0].id, ctx.auth) };
  }catch(e){ if(String(e.message).includes('unique')||e.code==='23505') throw new ApiError(409,'Nama site sudah ada.'); throw e; }
};
actions.siteImportMaster = async (ctx) => {
  requireRole(ctx.auth, CAN_MANAGE);
  const rows = Array.isArray(ctx.body.rows)?ctx.body.rows:[];
  if(!rows.length) throw new ApiError(400,'Tidak ada baris terbaca. Impor menerima CSV atau xlsx (sheet MASTERDATA / sheet pertama).');
  let created=0,updated=0,skipped=0; const errors=[];
  for(const [idx,row] of rows.entries()){
    // Kolom absen (kunci tidak ada di baris) berbeda dari kolom hadir tapi kosong:
    // yang absen tidak menyentuh data lama, yang hadir diperbarui apa adanya.
    const has=(...ks)=>ks.some((k)=>Object.prototype.hasOwnProperty.call(row,k));
    const get=(...ks)=>{for(const k of ks){const v=row[k];if(v!==undefined&&String(v).trim()!=='')return String(v).trim();}return '';};
    const name=cleanStr(get('Site','site','Nama site','nama_site','nama','name'),120);
    if(!name){skipped++;continue;}
    try{
      const ex=await q('SELECT id, weekly_targets FROM sites WHERE UPPER(name)=UPPER($1)',[name]);
      let teamId=null, teamTouched=has('Tim','tim','team');
      const teamName=get('Tim','tim','team');
      if(teamName){const t=await q('SELECT id FROM teams WHERE UPPER(name)=UPPER($1)',[teamName]);
        if(t.rows.length)teamId=t.rows[0].id;
        else{const nt=await q('INSERT INTO teams (name) VALUES ($1) RETURNING id',[cleanStr(teamName,120)]);teamId=nt.rows[0].id;}}
      const weekPresent=[]; for(let w=1;w<=16;w++) weekPresent.push(has('W'+w,'w'+w,'Minggu '+w));
      if(ex.rows.length){
        const sets=[]; const params=[ex.rows[0].id];
        const add=(col,val,cast)=>{params.push(val);sets.push(col+'=$'+params.length+(cast||''));};
        if(has('Area','area')) add('area',cleanStr(get('Area','area'),80));
        if(has('Region','region','wilayah')) add('region',cleanStr(get('Region','region','wilayah'),80));
        if(teamTouched) add('team_id',teamId);
        if(has('Personel','personel','personnel')) add('personnel',cleanStr(get('Personel','personel','personnel'),2000));
        if(weekPresent.some(Boolean)){
          const oldTg=Array.isArray(ex.rows[0].weekly_targets)?ex.rows[0].weekly_targets:[];
          const tg=Array.from({length:16},(_,i)=>weekPresent[i]
            ? clampPercent(get('W'+(i+1),'w'+(i+1),'Minggu '+(i+1)))
            : clampPercent(oldTg[i]));
          add('weekly_targets',JSON.stringify(tg),'::jsonb');
        }
        if(sets.length) await q('UPDATE sites SET '+sets.join(',')+',updated_at=now() WHERE id=$1',params);
        updated++;
      } else {
        const tg=Array.from({length:16},(_,i)=>weekPresent[i]?clampPercent(get('W'+(i+1),'w'+(i+1),'Minggu '+(i+1))):0);
        const mx=await q('SELECT COALESCE(MAX(sort),0)::int AS m FROM sites');
        await q(`INSERT INTO sites (name,area,region,team_id,personnel,target_mode,weekly_targets,sort) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
          [name,cleanStr(get('Area','area'),80),cleanStr(get('Region','region','wilayah'),80),teamId,
           cleanStr(get('Personel','personel','personnel'),2000),'kumulatif',JSON.stringify(tg),mx.rows[0].m+1]);
        created++;
      }
    }catch(e){skipped++;if(errors.length<10)errors.push('Baris '+(idx+2)+': '+e.message);}
  }
  return {created,updated,skipped,errors};
};
actions.weeklyProgressSave = async (ctx) => {
  const user=requireRole(ctx.auth, CAN_FIELD);
  const changes=Array.isArray(ctx.body.changes)?ctx.body.changes:[];
  changes.forEach((c)=>{ if (toInt(c.site_id)) assertSiteScope(ctx.auth, c.site_id); });
  let saved=0;
  for(const c of changes){
    const siteId=toInt(c.site_id), week=Math.min(16,Math.max(1,toInt(c.week_no,1))), val=clampPercent(c.actual);
    if(!siteId) continue;
    await q(`INSERT INTO weekly_progress (site_id,week_no,actual,updated_by,updated_at) VALUES ($1,$2,$3,$4,now())
      ON CONFLICT (site_id,week_no) DO UPDATE SET actual=EXCLUDED.actual,updated_by=EXCLUDED.updated_by,updated_at=now()`,[siteId,week,val,user.username]);
    await q(`INSERT INTO weekly_progress_history (site_id,week_no,value,username) VALUES ($1,$2,$3,$4)`,[siteId,week,val,user.username]);
    saved++;
  }
  return {ok:true,saved};
};
actions.progressImport = async (ctx) => {
  const user=requireRole(ctx.auth, CAN_FIELD);
  const rows=Array.isArray(ctx.body.rows)?ctx.body.rows:[]; // {site, week_no, actual}
  const sites=await listSites(ctx.auth); const byName={}; sites.forEach(s=>byName[s.name.toUpperCase()]=s.id);
  let saved=0,skipped=0;
  for(const r of rows){const id=byName[cleanStr(r.site,120).toUpperCase()]; if(!id){skipped++;continue;}
    const week=Math.min(16,Math.max(1,toInt(r.week_no,1))), val=clampPercent(r.actual);
    await q(`INSERT INTO weekly_progress (site_id,week_no,actual,updated_by,updated_at) VALUES ($1,$2,$3,$4,now())
      ON CONFLICT (site_id,week_no) DO UPDATE SET actual=EXCLUDED.actual,updated_by=EXCLUDED.updated_by,updated_at=now()`,[id,week,val,user.username]);
    await q(`INSERT INTO weekly_progress_history (site_id,week_no,value,username) VALUES ($1,$2,$3,$4)`,[id,week,val,user.username]); saved++;}
  return {saved,skipped};
};
actions.userResetPassword = async (ctx) => {
  requireRole(ctx.auth,['Admin']);
  const id=toInt(ctx.body.id); const t=await q('SELECT username, role FROM users WHERE id=$1',[id]);
  if(!t.rows.length) throw new ApiError(404,'Pengguna tidak ditemukan.');
  const err=validatePassword(ctx.body.password,t.rows[0].username,t.rows[0].role==='Lapangan'?4:6); if(err) throw new ApiError(400,err);
  const {salt,hash}=hashPassword(ctx.body.password);
  await q('UPDATE users SET password_hash=$2,salt=$3,failed_attempts=0,locked_until=NULL,updated_at=now() WHERE id=$1',[id,hash,salt]);
  await q('DELETE FROM sessions WHERE user_id=$1',[id]);
  return {ok:true};
};
actions.filesData = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites=await listSites(ctx.auth);
  const scope=scopeSiteId(ctx.auth);
  const docs=(scope
    ? await q(`SELECT d.*,s.name AS site_name FROM documents d JOIN sites s ON s.id=d.site_id WHERE d.site_id=$1 ORDER BY d.created_at DESC LIMIT 1000`,[scope])
    : await q(`SELECT d.*,s.name AS site_name FROM documents d JOIN sites s ON s.id=d.site_id ORDER BY d.created_at DESC LIMIT 1000`)).rows;
  const folders=(scope
    ? await q('SELECT * FROM doc_folders WHERE site_id=$1 ORDER BY parent_path,name',[scope])
    : await q('SELECT * FROM doc_folders ORDER BY parent_path,name')).rows;
  return {sites,documents:docs.map(d=>({...d,size:Number(d.size)})),folders,driveConfigured:driveConfigured(),maxFileBytes:MAX_FILE_BYTES};
};
actions.folderCreate = async (ctx) => {
  const user=requireRole(ctx.auth,CAN_FIELD);
  assertSiteScope(ctx.auth, ctx.body.siteId);
  const site=await getSite(ctx.body.siteId, ctx.auth); const name=cleanStr(ctx.body.name,120);
  if(!name) throw new ApiError(400,'Nama folder wajib diisi.');
  if(name.includes('/')||name.includes('\\')||name==='.'||name==='..') throw new ApiError(400,'Nama folder tidak valid.');
  const r=await q(`INSERT INTO doc_folders (site_id,parent_path,name,created_by) VALUES ($1,$2,$3,$4)
    ON CONFLICT (site_id,parent_path,name) DO NOTHING RETURNING id`,[site.id,cleanFolderPath(ctx.body.parent_path),name,user.username]);
  return {ok:true,id:r.rows.length?r.rows[0].id:null};
};
actions.documentsDeleteBulk = async (ctx) => {
  requireRole(ctx.auth,CAN_MANAGE);
  const ids=(Array.isArray(ctx.body.ids)?ctx.body.ids:[]).map(toInt).filter(Boolean);
  let deleted=0;
  for(const id of ids){const r=await q('SELECT * FROM documents WHERE id=$1',[id]); if(!r.rows.length)continue;
    if(r.rows[0].drive_file_id) await driveCall({op:'delete',fileId:r.rows[0].drive_file_id});
    await q('DELETE FROM documents WHERE id=$1',[id]); deleted++;}
  return {ok:true,deleted};
};
actions.beritaAcaraData = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites=await listSites(ctx.auth);
  const scope=scopeSiteId(ctx.auth);
  const rows=(scope
    ? await q(`SELECT b.*,s.name AS site_name,d.name AS file_name FROM berita_acara b
        LEFT JOIN sites s ON s.id=b.site_id LEFT JOIN documents d ON d.id=b.document_id WHERE b.site_id=$1 ORDER BY b.ba_date DESC NULLS LAST,b.id DESC`,[scope])
    : await q(`SELECT b.*,s.name AS site_name,d.name AS file_name FROM berita_acara b
        LEFT JOIN sites s ON s.id=b.site_id LEFT JOIN documents d ON d.id=b.document_id ORDER BY b.ba_date DESC NULLS LAST,b.id DESC`)).rows;
  return {sites,items:rows.map(r=>({...r,ba_date:dateStr(r.ba_date)}))};
};
actions.beritaAcaraSave = async (ctx) => {
  const user=requireRole(ctx.auth,CAN_FIELD);
  const title=cleanStr(ctx.body.title,200); if(!title) throw new ApiError(400,'Judul wajib diisi.');
  if (scopeSiteId(ctx.auth)) assertSiteScope(ctx.auth, ctx.body.site_id);
  if (toInt(ctx.body.id)) {
    const exBa=await q('SELECT site_id FROM berita_acara WHERE id=$1',[toInt(ctx.body.id)]);
    if (exBa.rows.length) assertSiteScope(ctx.auth, exBa.rows[0].site_id);
  }
  const vals=[toInt(ctx.body.site_id)||null,title,validDateOrNull(ctx.body.ba_date),toInt(ctx.body.document_id)||null];
  if(toInt(ctx.body.id)){await q('UPDATE berita_acara SET site_id=$2,title=$3,ba_date=$4,document_id=COALESCE($5,document_id) WHERE id=$1',[toInt(ctx.body.id),...vals]);return{id:toInt(ctx.body.id)};}
  const r=await q(`INSERT INTO berita_acara (site_id,title,ba_date,document_id,created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id`,[...vals,user.username]);
  return {id:r.rows[0].id};
};
actions.beritaAcaraDelete = async (ctx) => {
  requireRole(ctx.auth,CAN_MANAGE);
  await q('DELETE FROM berita_acara WHERE id=$1',[toInt(ctx.body.id)]); return {ok:true};
};
actions.generateDocumentTemplate = async (ctx) => {
  const user=requireRole(ctx.auth,CAN_FIELD);
  const b=ctx.body; assertSiteScope(ctx.auth, b.site_id); const site=await getSite(b.site_id, ctx.auth);
  const tpl=cleanStr(b.template,60)||'Surat Jalan';
  const rows=[['Site',site.name],['Nomor',cleanStr(b.nomor,80)],['Tanggal',cleanStr(b.tanggal,20)],['Kota',cleanStr(b.kota,80)],
    ['Nama penerima',cleanStr(b.nama_penerima,120)],['Jabatan penerima',cleanStr(b.jabatan_penerima,120)],
    ['Nama pengirim',cleanStr(b.nama_pengirim,120)],['Jabatan pengirim',cleanStr(b.jabatan_pengirim,120)],
    ['CCTV indoor',cleanStr(b.cctv_indoor,40)],['CCTV outdoor',cleanStr(b.cctv_outdoor,40)],
    ['NVR',cleanStr(b.nvr,40)],['Monitor',cleanStr(b.monitor,40)]];
  const doors=Array.isArray(b.doors)?b.doors:[];
  const doorRows=doors.length?doors.map((d,i)=>`<tr><td>${i+1}</td><td>${escapeHtml(cleanStr(d.nama,120))}</td><td>${escapeHtml(cleanStr(d.jenis,60))}</td><td>${escapeHtml(cleanStr(d.reader,20))}</td></tr>`).join(''):'<tr><td colspan="4">-</td></tr>';
  const html=`<!DOCTYPE html><html lang="id"><head><meta charset="utf-8"><title>${escapeHtml(tpl)} — ${escapeHtml(site.name)}</title>
<style>body{font-family:Arial,sans-serif;color:#17202a;margin:40px;line-height:1.55}h1{text-align:center;font-size:20px}
table{border-collapse:collapse;width:100%;margin:14px 0}th,td{border:1px solid #999;padding:7px 9px;text-align:left;font-size:14px}th{background:#eef2f6}
.sign{display:flex;gap:60px;margin-top:56px}.sign div{flex:1}.line{margin-top:72px;border-top:1px solid #333;padding-top:6px}
@media print{body{margin:18mm}}</style></head><body>
<h1>${escapeHtml(tpl.toUpperCase())}</h1><p style="text-align:center;color:#555">MPS FSS-TIS · dokumen HTML siap cetak (bukan Google Docs)</p>
<table>${rows.map(r=>`<tr><th style="width:32%">${escapeHtml(r[0])}</th><td>${escapeHtml(r[1]||'-')}</td></tr>`).join('')}</table>
<h2 style="font-size:16px">Data Access Control</h2>
<table><tr><th>No</th><th>Nama pintu</th><th>Jenis akses</th><th>Jumlah reader</th></tr>${doorRows}</table>
${cleanStr(b.catatan,2000)?`<h2 style="font-size:16px">Catatan</h2><p>${escapeHtml(cleanStr(b.catatan,2000)).replace(/\n/g,'<br>')}</p>`:''}
<p>Dibuat otomatis dari aplikasi MPS FSS-TIS oleh ${escapeHtml(user.name)}. Periksa kembali sebelum ditandatangani.</p>
<div class="sign"><div>Pengirim<div class="line">${escapeHtml(cleanStr(b.nama_pengirim,120)||'( nama & tanda tangan )')}</div></div>
<div>Penerima<div class="line">${escapeHtml(cleanStr(b.nama_penerima,120)||'( nama & tanda tangan )')}</div></div></div>
</body></html>`;
  const date=validDateOrNull(b.tanggal)||new Date().toISOString().slice(0,10);
  const fileName=`${tpl.replace(/\s+/g,'-')}-${site.name.replace(/\s+/g,'-')}-${date}.html`;
  const doc=await saveDocument(user,site,'D',fileName,'text/html',Buffer.from(html,'utf8').toString('base64'),'3. Pasca Pelaksanaan/Berita Acara');
  return {document:doc};
};
actions.materialMatrix = async (ctx) => {
  requireUserRead(ctx.auth);
  await q(`INSERT INTO material_items (name) SELECT DISTINCT name FROM materials ON CONFLICT (name) DO NOTHING`);
  const sites=await listSites(ctx.auth);
  const scope=scopeSiteId(ctx.auth);
  const items=(await q('SELECT name FROM material_items ORDER BY name')).rows.map(r=>r.name);
  const cells=(scope
    ? await q('SELECT item_name,site_id,status FROM material_matrix WHERE site_id=$1',[scope])
    : await q('SELECT item_name,site_id,status FROM material_matrix')).rows;
  return {sites,items,cells};
};
actions.materialItemAdd = async (ctx) => {
  requireRole(ctx.auth,CAN_MANAGE);
  const name=cleanStr(ctx.body.name,160); if(!name) throw new ApiError(400,'Nama item wajib diisi.');
  await q('INSERT INTO material_items (name) VALUES ($1) ON CONFLICT (name) DO NOTHING',[name]);
  return {ok:true};
};
actions.materialCellSave = async (ctx) => {
  const user=requireRole(ctx.auth,CAN_FIELD);
  const cells=Array.isArray(ctx.body.cells)?ctx.body.cells:[];
  cells.forEach((c)=>assertSiteScope(ctx.auth, c.site_id));
  const ok=['OK','OTW','PRS','','-'];
  let saved=0;
  for(const c of cells){const st=ok.includes(c.status)?c.status:'';
    await q(`INSERT INTO material_matrix (item_name,site_id,status,updated_by,updated_at) VALUES ($1,$2,$3,$4,now())
      ON CONFLICT (item_name,site_id) DO UPDATE SET status=EXCLUDED.status,updated_by=EXCLUDED.updated_by,updated_at=now()`,
      [cleanStr(c.item_name,160),toInt(c.site_id),st,user.username]); saved++;}
  return {ok:true,saved};
};
actions.docChecklistData = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites=await listSites(ctx.auth);
  const scope=scopeSiteId(ctx.auth);
  const cells=(scope
    ? await q('SELECT site_id,group_code,doc_name,status FROM doc_checklist WHERE site_id=$1',[scope])
    : await q('SELECT site_id,group_code,doc_name,status FROM doc_checklist')).rows;
  return {sites,cells};
};
actions.docChecklistSave = async (ctx) => {
  const user=requireRole(ctx.auth,CAN_FIELD);
  assertSiteScope(ctx.auth, ctx.body.site_id);
  const ok=['OK','PRS','','-']; const st=ok.includes(ctx.body.status)?ctx.body.status:'';
  // Hanya status yang disimpan. Nilai sensitif (password/PIN/dll) tidak pernah diterima/dicatat.
  await q(`INSERT INTO doc_checklist (site_id,group_code,doc_name,status,updated_by,updated_at) VALUES ($1,$2,$3,$4,$5,now())
    ON CONFLICT (site_id,group_code,doc_name) DO UPDATE SET status=EXCLUDED.status,updated_by=EXCLUDED.updated_by,updated_at=now()`,
    [toInt(ctx.body.site_id),cleanStr(ctx.body.group_code,2),cleanStr(ctx.body.doc_name,160),st,user.username]);
  return {ok:true};
};
actions.timeplanData = async (ctx) => {
  requireUserRead(ctx.auth);
  const sites=await listSites(ctx.auth);
  const teams=(await actions.teams(ctx)).teams;
  const {tasks}=await actions.tasks(ctx);
  return {sites,teams,tasks};
};


/* ---- pengingat shalat 5 waktu ke grup Telegram (send-only) ---- */
// Satu pesan per waktu shalat per tick berisi kota-kota site yang masuk
// waktunya, supaya grup tidak banjir. Tanpa Tahajud.
const PRAYER_CITIES = [
  ['Jakarta',7,'WIB'],['Cirebon',7,'WIB'],['Bandung',7,'WIB'],['Tangerang',7,'WIB'],
  ['Kudus',7,'WIB'],['Purwokerto',7,'WIB'],['Yogyakarta',7,'WIB'],['Solo',7,'WIB'],
  ['Pasuruan',7,'WIB'],['Jember',7,'WIB'],['Semarang',7,'WIB'],
  ['Bukittinggi',7,'WIB'],['Padang',7,'WIB'],['Medan',7,'WIB'],['Palembang',7,'WIB'],
  ['Pontianak',7,'WIB'],
  ['Bima',8,'WITA'],['Banjarmasin',8,'WITA'],['Balikpapan',8,'WITA'],
  ['Manado',8,'WITA'],['Palu',8,'WITA'],['Maumere',8,'WITA'],['Samarinda',8,'WITA'],
  ['Makassar',8,'WITA'],
];
const PRAYERS = [['Fajr','Subuh'],['Dhuhr','Dzuhur'],['Asr','Ashar'],['Maghrib','Maghrib'],['Isha','Isya']];
function secretOk(given) {
  if (!given) return false;
  const got = crypto.createHash('sha256').update(String(given)).digest('hex');
  const a = Buffer.from(got), b = Buffer.from('313a7a511ab7b504ee28df7dbf8803c5da4423a9d258c02cf6c24afc52dfc124');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
async function telegramGroupChatId() {
  if (process.env.TELEGRAM_CHAT_ID) return process.env.TELEGRAM_CHAT_ID;
  const saved = await q(`SELECT value FROM settings WHERE key='telegram_group_chat_id'`);
  if (saved.rows.length && saved.rows[0].value) return String(saved.rows[0].value);
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) return null;
  try {
    const r = await fetch('https://api.telegram.org/bot' + token + '/getUpdates?limit=100');
    const j = await r.json();
    const chats = [];
    for (const u of (j.result || [])) {
      const c = (u.message && u.message.chat) || (u.my_chat_member && u.my_chat_member.chat);
      if (c && (c.type === 'group' || c.type === 'supergroup')) chats.push(c);
    }
    const pick = chats.filter((c) => /fss/i.test(c.title || '')).pop() || chats.pop();
    if (pick) {
      await q(`INSERT INTO settings (key,value) VALUES ('telegram_group_chat_id',$1::jsonb)
        ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, [JSON.stringify(String(pick.id))]);
      return String(pick.id);
    }
  } catch (e) { /* grup belum ditemukan */ }
  return null;
}
async function fetchPrayerCity(city, y, m, d) {
  const url = 'https://api.aladhan.com/v1/timingsByCity/' + d + '-' + m + '-' + y +
    '?city=' + encodeURIComponent(city) + '&country=Indonesia&method=20';
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      const resp = await fetch(url, { signal: ctrl.signal });
      clearTimeout(timer);
      if (resp.status === 429) { await new Promise((r) => setTimeout(r, 1500 * (attempt + 1))); continue; }
      const j = await resp.json();
      if (j && j.data && j.data.timings) return j.data.timings;
    } catch (e) { /* coba lagi di bawah */ }
    await new Promise((r) => setTimeout(r, 600 * (attempt + 1)));
  }
  return null;
}
async function prayerSchedule(dateStr) {
  const key = 'prayer_schedule_' + dateStr;
  const cached = await q('SELECT value FROM settings WHERE key=$1', [key]);
  let out = {};
  if (cached.rows.length && cached.rows[0].value && typeof cached.rows[0].value === 'object') {
    out = cached.rows[0].value;
  }
  const missing = PRAYER_CITIES.map(([city]) => city).filter((city) => !out[city]);
  if (!missing.length) return out;
  // Cache tidak lengkap bukan final: lengkapi kota yang kurang pada tick ini.
  // Ambil paralel terbatas 6 kota sekaligus supaya tidak kena rate limit
  // dan tidak timeout seperti ambil berurutan 24 kota.
  const [y, m, d] = dateStr.split('-');
  for (let i = 0; i < missing.length; i += 6) {
    const batch = missing.slice(i, i + 6);
    const results = await Promise.all(batch.map((city) => fetchPrayerCity(city, y, m, d)));
    batch.forEach((city, idx) => { if (results[idx]) out[city] = results[idx]; });
  }
  if (Object.keys(out).length) {
    await q(`INSERT INTO settings (key,value) VALUES ($1,$2::jsonb)
      ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, [key, JSON.stringify(out)]);
  }
  return out;
}
/* Kirim satu grup kota untuk satu waktu shalat. Log anti-duplikat diklaim
   dulu (mencegah tick bersamaan dobel), tetapi dilepas lagi bila Telegram
   menolak/gagal, supaya tick berikutnya mencoba lagi. Terkirim hanya
   tercatat bila Telegram benar menerima. senders bisa distub saat uji. */
/* Teks pesan pengingat. Jumat Dzuhur diganti Shalat Jumat bagi pria
   (perintah CEO Armend 25 Dec 2026). dateStr adalah tanggal WIB; pada jam
   Dzuhur tanggal setempat kota WITA sama, jadi hari Jumatnya sama.
   Label log anti-duplikat tetap "Dzuhur" supaya tidak dobel/kirim ulang. */
function prayerMessage(label, lines, dateStr) {
  const isFriday = new Date(dateStr + 'T00:00:00Z').getUTCDay() === 5;
  if (label === 'Dzuhur' && isFriday) {
    return '🕌 Waktu Shalat Jumat\n' + lines.join('\n') +
      '\nBagi pria, mari bersiap dan berangkat Shalat Jumat tepat waktu. — Project FSS TIS';
  }
  return '🕌 Waktu Shalat ' + label + '\n' + lines.join('\n') +
    '\nMari tinggalkan pekerjaan sejenak dan shalat tepat waktu. — Project FSS TIS';
}
async function deliverPrayer(label, due, chat, dateStr, senders) {
  const send = senders || {
    adhan: (text) => sendTelegramAdhan(text, chat, label),
    text: (text) => sendTelegram(text, chat),
  };
  const claimed = [];
  const lines = [];
  for (const d of due) {
    const log = await q(`INSERT INTO prayer_reminder_log (log_date,prayer,city)
      VALUES ($1,$2,$3) ON CONFLICT (log_date,prayer,city) DO NOTHING RETURNING id`,
      [dateStr, label, d.logCity || d.city]);
    if (log.rows.length) { claimed.push(d.logCity || d.city); lines.push(d.line); }
  }
  if (!claimed.length) return { sent: false, cities: [] };
  const text = prayerMessage(label, lines, dateStr);
  let ok = false;
  try { ok = (await send.adhan(text)) || (await send.text(text)); } catch (e) { ok = false; }
  if (!ok) {
    await q(`DELETE FROM prayer_reminder_log WHERE log_date=$1 AND prayer=$2 AND city = ANY($3::text[])`,
      [dateStr, label, claimed]);
    return { sent: false, cities: claimed, failed: true };
  }
  return { sent: true, cities: claimed };
}

/* Kota jadwal shalat per site: nama site yang tidak memuat nama kota
   dipetakan eksplisit; sisanya dicocokkan dari nama site. */
const SITE_PRAYER_CITY = {
  'STO KOTA':'Jakarta','STO KEBAYORAN':'Jakarta','STO JATINEGARA':'Jakarta',
  'STO MANGGA BESAR':'Jakarta','STO CEMPAKA PUTIH':'Jakarta',
  'STO CICADAS':'Bandung','STO LEMBONG':'Bandung','STO CIKUPA':'Tangerang',
  'STO GOMBEL':'Semarang','STO SEI KAKAP':'Pontianak','STO PANIKI':'Makassar',
  'STO MANADO B':'Manado','STO PALU 1':'Palu','STO SOLO GLADAK':'Solo',
  'STO JEMBER COKRO':'Jember','STO BUKIT TINGGI':'Bukittinggi',
};
function sitePrayerCity(siteName) {
  const name = String(siteName || '').toUpperCase();
  if (SITE_PRAYER_CITY[name]) return SITE_PRAYER_CITY[name];
  const hit = PRAYER_CITIES.find(([city]) => name.includes(city.toUpperCase()));
  return hit ? hit[0] : null;
}
actions.prayerTick = async (ctx) => {
  if (!secretOk(ctx.body.secret)) throw new ApiError(403, 'Secret penjadwal salah.');
  if (!process.env.TELEGRAM_BOT_TOKEN) throw new ApiError(503, 'TELEGRAM_BOT_TOKEN belum ada di server.');
  const chat = await telegramGroupChatId();
  if (!chat) throw new ApiError(503, 'Grup Telegram belum ditemukan server. Kirim satu pesan di grup Project FSs TIS, lalu tick lagi.');
  if (ctx.body.test) {
    const testText = '[TES] Pengingat shalat otomatis Project FSS TIS sudah terpasang, lengkap dengan suara azan. Pesan berikutnya masuk sendiri pada 5 waktu shalat, tanpa Tahajud. — MPS FSS-TIS';
    const audio = await sendTelegramAdhan(testText, chat);
    const sent = audio || await sendTelegram(testText, chat);
    if (!sent) throw new ApiError(502, 'Telegram menolak pesan tes.');
    return { ok: true, test: true, sent: 1, audio: !!audio };
  }
  const now = new Date();
  // Tanggal acuan WIB (UTC+7); kota WITA tanggalnya sama kecuali lewat tengah malam setempat.
  const wib = new Date(now.getTime() + 7 * 3600 * 1000);
  const dateStr = wib.toISOString().slice(0, 10);
  const schedule = await prayerSchedule(dateStr);
  let sentMessages = 0; const sentPrayers = [];
  for (const [key, label] of PRAYERS) {
    const due = [];
    for (const [city, offset, tz] of PRAYER_CITIES) {
      const t = schedule[city] && schedule[city][key];
      if (!t) continue;
      const [hh, mm] = String(t).slice(0, 5).split(':').map(Number);
      const local = new Date(now.getTime() + offset * 3600 * 1000);
      const localMin = local.getUTCHours() * 60 + local.getUTCMinutes();
      const diff = localMin - (hh * 60 + mm);
      if (diff < 0 || diff > 14) continue; // jendela 15 menit, tick tiap 5 menit
      due.push({ city, line: city + ' ' + String(t).slice(0, 5) + ' ' + tz });
    }
    if (due.length) {
      const r = await deliverPrayer(label, due, chat, dateStr);
      if (r.sent) { sentMessages++; sentPrayers.push(label); }
    }
    // Alert azan juga masuk grup khusus site yang alamat grupnya diisi
    // (perintah CEO Armend 28 Dec 2026, grup STO Yogyakarta).
    const siteChats = await q(`SELECT id,name,telegram_chat_id FROM sites
      WHERE telegram_chat_id IS NOT NULL AND telegram_chat_id <> ''`);
    for (const site of siteChats.rows) {
      const city = sitePrayerCity(site.name);
      const d = due.find((x) => x.city === city);
      if (!d) continue;
      const r = await deliverPrayer(label,
        [{ city, logCity: city + '@site' + site.id, line: site.name + ' ' + d.line.split(' ').slice(1).join(' ') }],
        String(site.telegram_chat_id), dateStr);
      if (r.sent) { sentMessages++; if (!sentPrayers.includes(label)) sentPrayers.push(label); }
    }
  }
  return { ok: true, date: dateStr, sent_messages: sentMessages, prayers: sentPrayers };
};

/* ---------------- handler ---------------- */
async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body) return JSON.parse(req.body);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}
function sendJson(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}
async function handler(req, res) {
  try {
    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: 'Gunakan POST dengan JSON {action, ...}.' });
    }
    if (!process.env.DATABASE_URL && !sqlClient) {
      return sendJson(res, 503, {
        error: 'Aplikasi belum siap dipakai. Hubungi administrator untuk menyelesaikan pemasangan.',
      });
    }
    const body = await readBody(req);
    const action = cleanStr(body.action, 60);
    if (!actions[action]) return sendJson(res, 400, { error: 'Action tidak dikenal.' });
    await ensureSchema();
    const auth = await getAuth(req);
    const result = await actions[action]({ req, res, body, auth });
    return sendJson(res, 200, result || { ok: true });
  } catch (e) {
    if (e instanceof ApiError) return sendJson(res, e.status, { error: e.message });
    // Jangan log isi permintaan (bisa berisi password/secret); cukup pesan error server.
    console.error('MPS API error:', e && e.message ? e.message : 'unknown');
    return sendJson(res, 500, { error: 'Terjadi kesalahan di server. Coba lagi; bila berlanjut hubungi administrator.' });
  }
}
module.exports = handler;
// Untuk uji lokal saja (tidak dipakai di produksi).
module.exports._test = {
  SEED_SITES, weightedProgress, validatePassword, parseCsv, toCsv, clampPercent,
  hashPassword, verifyPassword, CATEGORIES, DEFAULT_WEIGHTS, MAX_FILE_BYTES,
  DRIVE_NOT_CONNECTED, actions, uploadCategory, normalizeSite, cleanFolderPath, safeMime, deliverPrayer,
  prayerMessage, adhanAudioFor,
  setSql(p) { sqlClient = p; schemaReady = null; },
};
