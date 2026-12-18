/**
 * MPS SFF-TIS — Google Apps Script: penyimpanan berkas ke Google Drive pemilik.
 *
 * Pasang:
 * 1. Buka https://script.google.com (login akun Google pemilik Drive), proyek baru.
 * 2. Hapus isi editor, tempel seluruh file ini, simpan.
 * 3. Project Settings (ikon gerigi) > Script Properties > Add script property:
 *      Property: DRIVE_SECRET   Value: kata sandi acak panjang (sama persis dengan
 *      Environment Variable DRIVE_SECRET di Vercel). Jangan bagikan nilai ini.
 * 4. Deploy > New deployment > Web app:
 *      Execute as: Me   |   Who has access: Anyone
 *    (Akses "Anyone" aman karena setiap permintaan wajib membawa secret yang benar;
 *     tanpa secret, permintaan ditolak.)
 * 5. Salin URL Web app (berakhiran /exec) ke Environment Variable
 *    DRIVE_WEBHOOK_URL di Vercel, lalu redeploy.
 *
 * Operasi (POST JSON):
 *   {secret, op:'upload',   name, mime, base64, folderPath} -> {fileId, url, name, size}
 *   {secret, op:'download', fileId}                          -> {base64, mime, name, size}
 *   {secret, op:'delete',   fileId}                          -> {ok:true}
 * Folder dibuat otomatis mengikuti folderPath, mis.
 *   MPS SFF-TIS/D - Berita Acara/STO KOTA
 */

function jsonOut_(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

function checkSecret_(given) {
  var expected = PropertiesService.getScriptProperties().getProperty('DRIVE_SECRET');
  if (!expected) return 'DRIVE_SECRET belum diset di Script Properties.';
  if (!given || String(given) !== String(expected)) return 'Secret tidak cocok.';
  return null;
}

function safeName_(name) {
  var s = String(name || 'berkas').replace(/[\\/:*?"<>|]/g, '-').trim();
  return s.slice(0, 180) || 'berkas';
}

/** Ambil/buat folder berjenjang dari path "A/B/C" mulai dari My Drive. */
function folderByPath_(folderPath) {
  var parts = String(folderPath || 'MPS SFF-TIS')
    .split('/').map(function (p) { return safeName_(p); }).filter(Boolean);
  if (!parts.length) parts = ['MPS SFF-TIS'];
  var folder = DriveApp.getRootFolder();
  for (var i = 0; i < parts.length; i++) {
    var it = folder.getFoldersByName(parts[i]);
    folder = it.hasNext() ? it.next() : folder.createFolder(parts[i]);
  }
  return folder;
}

function doPost(e) {
  try {
    var body = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    var secretError = checkSecret_(body.secret);
    if (secretError) return jsonOut_({ error: secretError });

    if (body.op === 'upload') {
      if (!body.base64) return jsonOut_({ error: 'base64 kosong.' });
      var bytes = Utilities.base64Decode(String(body.base64));
      var blob = Utilities.newBlob(bytes, body.mime || 'application/octet-stream', safeName_(body.name));
      var folder = folderByPath_(body.folderPath);
      var file = folder.createFile(blob);
      return jsonOut_({
        fileId: file.getId(),
        url: file.getUrl(),
        name: file.getName(),
        size: file.getSize()
      });
    }

    if (body.op === 'download') {
      if (!body.fileId) return jsonOut_({ error: 'fileId kosong.' });
      var f = DriveApp.getFileById(String(body.fileId));
      var b = f.getBlob();
      return jsonOut_({
        base64: Utilities.base64Encode(b.getBytes()),
        mime: b.getContentType(),
        name: f.getName(),
        size: f.getSize()
      });
    }

    if (body.op === 'delete') {
      if (!body.fileId) return jsonOut_({ error: 'fileId kosong.' });
      DriveApp.getFileById(String(body.fileId)).setTrashed(true);
      return jsonOut_({ ok: true });
    }

    return jsonOut_({ error: 'op tidak dikenal: ' + String(body.op || '') });
  } catch (err) {
    return jsonOut_({ error: String(err && err.message ? err.message : err) });
  }
}

/** Buka URL Web app di browser untuk memastikan deployment hidup (tanpa data). */
function doGet() {
  return jsonOut_({ ok: true, service: 'MPS SFF-TIS Drive', hint: 'Gunakan POST dari aplikasi.' });
}
