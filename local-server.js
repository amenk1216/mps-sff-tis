'use strict';
/** Server lokal sederhana untuk uji coba (di Vercel file ini tidak dipakai).
 *  Jalankan: DATABASE_URL=... DRIVE_WEBHOOK_URL=... DRIVE_SECRET=... npm start
 *  Lalu buka http://localhost:3000
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const api = require('./api/index.js');

const port = Number(process.env.PORT) || 3000;
const indexFile = path.join(__dirname, 'public', 'index.html');

http.createServer(async (req, res) => {
  if (req.url.startsWith('/api')) return api(req, res);
  try {
    const html = await fs.promises.readFile(indexFile);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
  } catch (_) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('public/index.html tidak ditemukan');
  }
}).listen(port, () => console.log('MPS SFF-TIS lokal: http://localhost:' + port));
