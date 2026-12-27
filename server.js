'use strict';
/* خادم تطبيق «قتلني» — Node.js بلا أي تبعيات خارجية.
   الأسرار من متغيرات البيئة فقط. انظر README.md و .env.example */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const tls = require('tls');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'db.json');
const DEV_MODE = process.env.DEV_MODE === '1' || process.env.DEV_MODE === 'true';
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const SMTP = {
  host: process.env.SMTP_HOST || '',
  port: parseInt(process.env.SMTP_PORT || '587', 10),
  user: process.env.SMTP_USER || '',
  pass: process.env.SMTP_PASS || '',
  from: process.env.SMTP_FROM || process.env.SMTP_USER || '',
  secure: process.env.SMTP_SECURE === '1' || process.env.SMTP_SECURE === 'true',
};
const CODE_TTL_MS = 10 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_CODE_ATTEMPTS = 5;
const SESSION_TTL_MS = 90 * 24 * 3600 * 1000;
const MAX_IMAGE_BYTES = 2 * 1024 * 1024;
const MAX_VIDEO_BYTES = 8 * 1024 * 1024;
const MAX_POST_BODY = 12 * 1024 * 1024; // فيديو 8MB بـbase64 + هامش
const IMAGE_MIMES = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
const VIDEO_MIMES = ['video/mp4', 'video/webm'];

/* ---------------- قاعدة بيانات JSON بكتابة ذرية ---------------- */
let db = { users: [], codes: [], sessions: [], posts: [], stories: [], notifications: [] };
let writeQueue = Promise.resolve();
function loadDb() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    db = Object.assign(db, parsed);
  } catch (e) { /* ملف جديد */ }
}
function saveDb() {
  const snapshot = JSON.stringify(db, null, 1);
  writeQueue = writeQueue.then(() => new Promise((resolve) => {
    fs.mkdir(path.dirname(DATA_FILE), { recursive: true }, () => {
      const tmp = DATA_FILE + '.tmp.' + process.pid;
      fs.writeFile(tmp, snapshot, { mode: 0o600 }, (err) => {
        if (err) { console.error('DB write error:', err.message); return resolve(); }
        fs.rename(tmp, DATA_FILE, (err2) => {
          if (err2) console.error('DB rename error:', err2.message);
          resolve();
        });
      });
    });
  }));
  return writeQueue;
}
loadDb();

/* ---------------- أدوات ---------------- */
const uid = () => crypto.randomUUID();
const now = () => Date.now();
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
const cleanText = (s, max) => String(s == null ? '' : s).trim().slice(0, max);
const validPhone = (p) => /^\+?\d{7,15}$/.test(String(p || '').replace(/[\s-]/g, ''));
const normPhone = (p) => String(p || '').replace(/[\s-]/g, '');
const validEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(e || '').trim());
const normEmail = (e) => String(e || '').trim().toLowerCase();

/* rate limiting بسيط في الذاكرة */
const rateBuckets = new Map();
function rateLimited(key, limit, windowMs) {
  const t = now();
  let arr = (rateBuckets.get(key) || []).filter((x) => t - x < windowMs);
  arr.push(t);
  rateBuckets.set(key, arr);
  if (rateBuckets.size > 10000) rateBuckets.clear();
  return arr.length > limit;
}

/* ---------------- إرسال بريد عبر SMTP (عميل بسيط) ---------------- */
/* اسم المرسل بالعربية «قتلني»: أمر MAIL FROM يحتاج عنواناً نقياً فقط
   (الصيغة العربية الخام كسرته عند Brevo بـ501)، والاسم العربي يروح
   في ترويسة From مرمّزاً RFC 2047 encoded-word UTF-8 base64. */
function smtpFromAddress() {
  const raw = String(SMTP.from || '').trim();
  const angled = raw.match(/<([^<>\s]+@[^<>\s]+)>/);
  if (angled) return angled[1].trim();
  const bare = raw.match(/[^\s<>"]+@[^\s<>"]+/);
  return bare ? bare[0].trim() : raw;
}
function smtpFromHeader() {
  const encodedName = Buffer.from('قتلني', 'utf8').toString('base64');
  return '=?UTF-8?B?' + encodedName + '?= <' + smtpFromAddress() + '>';
}
function smtpSend(to, subject, text) {
  return new Promise((resolve, reject) => {
    if (!SMTP.host || !SMTP.from) return reject(new Error('SMTP not configured'));
    let socket;
    let buffer = '';
    let step = 0;
    let settled = false;
    const done = (err) => { if (!settled) { settled = true; try { socket && socket.destroy(); } catch (_) {} err ? reject(err) : resolve(); } };
    const timer = setTimeout(() => done(new Error('SMTP timeout')), 20000);
    const finish = (err) => { clearTimeout(timer); done(err); };
    const b64 = (s) => Buffer.from(String(s), 'utf8').toString('base64');
    const msg = [
      'From: ' + smtpFromHeader(),
      'To: ' + to,
      'Subject: =?UTF-8?B?' + b64(subject) + '?=',
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
      '',
      b64(text),
      '.',
    ].join('\r\n');
    const commands = [];
    function queue() {
      commands.length = 0;
      commands.push('EHLO qatalni');
      if (!SMTP.secure && SMTP.port === 587) commands.push('STARTTLS');
      // بعد STARTTLS نحتاج EHLO ثانية؛ تُدار في المعالج أدناه
      if (SMTP.user) { commands.push('AUTH LOGIN'); commands.push(b64(SMTP.user)); commands.push(b64(SMTP.pass)); }
      commands.push('MAIL FROM:<' + smtpFromAddress() + '>');
      commands.push('RCPT TO:<' + to + '>');
      commands.push('DATA');
      commands.push(msg);
      commands.push('QUIT');
    }
    queue();
    function onData(chunk) {
      buffer += chunk.toString('utf8');
      let idx;
      while ((idx = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, idx); buffer = buffer.slice(idx + 2);
        const code = parseInt(line.slice(0, 3), 10);
        if (line[3] === '-') continue; // سطر متعدد الأسطر
        if (code >= 400) return finish(new Error('SMTP ' + code + ': ' + line.slice(4, 120)));
        if (step >= commands.length) return finish();
        const cmd = commands[step++];
        socket.write(cmd + '\r\n');
        if (cmd === 'STARTTLS') {
          // نرقّي الاتصال إلى TLS بعد رد 220 القادم: نوقف القراءة ونبدل المقبس
          socket.removeListener('data', onData);
          socket.once('data', () => {
            const plain = socket;
            socket = tls.connect({ socket: plain, servername: SMTP.host }, () => {
              socket.on('data', onData);
              socket.write('EHLO qatalni\r\n');
              // الرد على EHLO سيحرّك الخطوة التالية (AUTH أو MAIL)
            });
            socket.on('error', finish);
          });
          return;
        }
      }
    }
    const onConnect = () => { socket.on('data', onData); };
    socket = SMTP.secure
      ? tls.connect({ host: SMTP.host, port: SMTP.port, servername: SMTP.host }, onConnect)
      : net.connect({ host: SMTP.host, port: SMTP.port }, onConnect);
    socket.on('error', finish);
  });
}

/* ---------------- HTTP ---------------- */
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': CORS_ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}
function readBody(req, maxBytes) {
  const limit = maxBytes || 200000;
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0, done = false;
    const fail = (e) => { if (!done) { done = true; reject(e); } };
    req.on('data', (c) => {
      total += c.length;
      if (total > limit) { fail(new Error('too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (done) return; done = true;
      if (!total) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (_) { reject(new Error('bad json')); }
    });
    req.on('error', fail);
    req.on('aborted', () => fail(new Error('aborted')));
  });
}
/* جلسة موقّعة تعيش بعد إعادة نشر الخادم (بيانات Render المجانية تُفقد):
   التوكن يحمل بيانات الحساب الأساسية وموقّع بمفتاح مشتق من سر موجود أصلاً
   في متغيرات البيئة (SMTP_PASS) — لا سر جديد ولا سر داخل الكود.
   إن غاب السر (تطوير محلي) نرجع للجلسات العشوائية المخزنة كما كانت. */
function sessionKey() {
  const secret = process.env.SESSION_SECRET || SMTP.pass || '';
  if (!secret) return null;
  return crypto.createHash('sha256').update('qatalni-session-v2:' + secret).digest();
}
const b64url = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (str) => Buffer.from(String(str).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
function issueToken(user) {
  const key = sessionKey();
  if (!key) {
    const token = crypto.randomBytes(32).toString('hex');
    db.sessions.push({ tokenHash: sha256(token), userId: user.id, createdAt: now(), expiresAt: now() + SESSION_TTL_MS });
    db.sessions = db.sessions.filter((s) => s.expiresAt > now());
    return token;
  }
  const payload = b64url(JSON.stringify({
    uid: user.id, email: user.email || '', phone: user.phone || '',
    name: user.name || '', bio: user.bio || '', exp: now() + SESSION_TTL_MS,
  }));
  const sig = b64url(crypto.createHmac('sha256', key).update('v2.' + payload).digest());
  return 'v2.' + payload + '.' + sig;
}
function userFromSignedToken(token) {
  const key = sessionKey();
  if (!key || !token.startsWith('v2.')) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const expect = b64url(crypto.createHmac('sha256', key).update('v2.' + parts[1]).digest());
  if (!timingSafeEqual(expect, parts[2])) return null;
  let data;
  try { data = JSON.parse(unb64url(parts[1]).toString('utf8')); } catch (_) { return null; }
  if (!data || !data.uid || !data.exp || data.exp < now()) return null;
  // تسجيل خروج سابق يبقى محترماً ما دامت قائمة الإلغاء موجودة
  if (db.sessions.some((s) => s.revoked && timingSafeEqual(s.tokenHash, sha256(token)))) return null;
  let user = db.users.find((u) => u.id === data.uid) || (data.email ? db.users.find((u) => u.email === data.email) : null);
  if (!user) {
    // قاعدة البيانات ضاعت مع إعادة النشر: نعيد بناء الحساب من التوكن الموقّع نفسه
    user = {
      id: data.uid, phone: data.phone || '', email: data.email || '',
      name: cleanText(data.name, 60) || 'سلطان أبو إلياس',
      bio: cleanText(data.bio, 300) || 'من تهامة، أكتب القصص وأحب الضحك 🌴',
      createdAt: now(),
    };
    db.users.push(user);
    saveDb();
  }
  return user;
}
function authUser(req, url) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : ((url && url.searchParams.get('t')) || '');
  if (!token) return null;
  if (token.startsWith('v2.')) return userFromSignedToken(token);
  const hash = sha256(token);
  const sess = db.sessions.find((s) => !s.revoked && timingSafeEqual(s.tokenHash, hash) && s.expiresAt > now());
  if (!sess) return null;
  return db.users.find((u) => u.id === sess.userId) || null;
}
function publicUser(u) { return { id: u.id, name: u.name, bio: u.bio, phone: u.phone, email: u.email }; }
function notify(userId, text) {
  db.notifications.unshift({ id: uid(), userId, text, time: now(), read: false });
  db.notifications = db.notifications.slice(0, 5000);
}
/* التحقق من وسيط مرفق: {type:'image'|'video', mime, data:'data:<mime>;base64,...'} */
function cleanMedia(media) {
  if (media == null) return null;
  const type = media.type;
  const mime = String(media.mime || '').toLowerCase();
  const data = String(media.data || '');
  const m = data.match(/^data:([a-z0-9.+-]+\/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$/i);
  if (!m || m[1].toLowerCase() !== mime) return { error: 'الملف المرفق ما هو صالح' };
  const b64 = m[2].replace(/\s/g, '');
  if (b64.length % 4 !== 0) return { error: 'الملف المرفق ما هو صالح' };
  let buf;
  try { buf = Buffer.from(b64, 'base64'); } catch (_) { return { error: 'الملف المرفق ما هو صالح' }; }
  if (!buf.length) return { error: 'الملف المرفق فاضي' };
  if (type === 'image') {
    if (!IMAGE_MIMES.includes(mime)) return { error: 'الصورة لازم تكون JPG أو PNG أو GIF أو WebP' };
    if (buf.length > MAX_IMAGE_BYTES) return { error: 'الصورة كبيرة، الحد 2 ميجا' };
    const okMagic =
      (mime === 'image/jpeg' && buf[0] === 0xff && buf[1] === 0xd8) ||
      (mime === 'image/png' && buf.subarray(0, 8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]))) ||
      (mime === 'image/gif' && buf.subarray(0, 4).toString('ascii') === 'GIF8') ||
      (mime === 'image/webp' && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP');
    if (!okMagic) return { error: 'الملف ما هو صورة صحيحة' };
  } else if (type === 'video') {
    if (!VIDEO_MIMES.includes(mime)) return { error: 'الفيديو لازم يكون MP4 أو WebM' };
    if (buf.length > MAX_VIDEO_BYTES) return { error: 'الفيديو كبير، الحد 8 ميجا. اختر فيديو أقصر' };
    const okMagic =
      (mime === 'video/mp4' && buf.subarray(4, 8).toString('ascii') === 'ftyp') ||
      (mime === 'video/webm' && buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3);
    if (!okMagic) return { error: 'الملف ما هو فيديو صحيح' };
  } else {
    return { error: 'نوع المرفق غير معروف' };
  }
  return { type, mime, data: 'data:' + mime + ';base64,' + b64, size: buf.length };
}
function mediaMeta(media) {
  if (!media) return null;
  return { type: media.type, mime: media.mime, size: media.size || 0 };
}
function serveMedia(req, res, media, publicCache) {
  if (!media || !media.data) return send(res, 404, { error: 'الملف ما هو موجود' });
  const b64 = String(media.data).split(',')[1] || '';
  const buf = Buffer.from(b64, 'base64');
  const headers = {
    'Content-Type': media.mime || 'application/octet-stream',
    'Access-Control-Allow-Origin': CORS_ORIGIN,
    'Cache-Control': publicCache ? 'public, max-age=86400' : 'private, max-age=86400',
    'Accept-Ranges': 'bytes',
    'X-Content-Type-Options': 'nosniff',
  };
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (m && (m[1] || m[2])) {
    let start = m[1] ? parseInt(m[1], 10) : Math.max(0, buf.length - parseInt(m[2], 10));
    let end = m[1] && m[2] ? Math.min(parseInt(m[2], 10), buf.length - 1) : buf.length - 1;
    if (start > end || start >= buf.length) {
      res.writeHead(416, { ...headers, 'Content-Range': 'bytes */' + buf.length });
      return res.end();
    }
    res.writeHead(206, { ...headers, 'Content-Range': `bytes ${start}-${end}/${buf.length}`, 'Content-Length': end - start + 1 });
    return res.end(buf.subarray(start, end + 1));
  }
  res.writeHead(200, { ...headers, 'Content-Length': buf.length });
  return res.end(buf);
}
function postView(p, me, light) {
  const author = db.users.find((u) => u.id === p.authorId);
  return {
    id: p.id, authorId: p.authorId, author: author ? author.name : 'مستخدم',
    text: p.text, feeling: p.feeling || '', media: light ? mediaMeta(p.media) : (p.media || null), bg: p.bg || '', location: p.location || '', activity: p.activity || '', tags: p.tags || '', privacy: p.privacy || 'public', time: p.time,
    likes: p.likes.length, liked: me ? p.likes.includes(me.id) : false,
    reactions: p.reactions, myReaction: me ? (p.myReactions[me.id] || '') : '',
    saved: me ? p.saves.includes(me.id) : false,
    shares: p.shares || 0, sharedFrom: p.sharedFrom || '',
    comments: p.comments.map((c) => {
      const cu = db.users.find((u) => u.id === c.authorId);
      return { id: c.id, authorId: c.authorId, author: cu ? cu.name : 'مستخدم', text: c.text, time: c.time };
    }),
  };
}


/* ----- صفحة رابط عام لكل منشور/فيديو مثل فيسبوك ----- */
const escHtml = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function publicOrigin(req) {
  const configured = String(process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, '');
  if (/^https?:\/\/[^\s]+$/i.test(configured)) return configured;
  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'qatalni-server.onrender.com').split(',')[0].trim();
  return (/^https?$/.test(proto) ? proto : 'https') + '://' + (/^[a-z0-9.:-]+$/i.test(host) ? host : 'qatalni-server.onrender.com');
}
function sendHtml(res, status, html) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': status === 200 ? 'public, max-age=60' : 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self' https://wa.me",
  });
  res.end(html);
}
function publicPostPage(req, post) {
  const author = db.users.find((u) => u.id === post.authorId);
  const authorName = author ? author.name : 'مستخدم قتلني';
  const origin = publicOrigin(req);
  const pageUrl = origin + '/p/' + encodeURIComponent(post.id);
  const mediaUrl = pageUrl + '/media';
  const isVideo = post.media && post.media.type === 'video';
  const isImage = post.media && post.media.type === 'image';
  const title = (isVideo ? 'فيديو ' : 'منشور ') + authorName + ' على قتلني';
  const desc = cleanText(post.text || (isVideo ? 'شاهد الفيديو على قتلني' : 'شاهد المنشور على قتلني'), 220);
  const shareText = title + (post.text ? '\n' + cleanText(post.text, 300) : '') + '\n' + pageUrl;
  const waUrl = 'https://wa.me/?text=' + encodeURIComponent(shareText);
  const date = new Date(post.time).toLocaleString('ar-YE', { dateStyle: 'medium', timeStyle: 'short' });
  const mediaHtml = isVideo
    ? '<video controls playsinline preload="metadata" src="' + escHtml(mediaUrl) + '"></video>'
    : isImage ? '<img src="' + escHtml(mediaUrl) + '" alt="صورة المنشور">' : '';
  const ogMedia = isVideo
    ? '<meta property="og:video" content="' + escHtml(mediaUrl) + '"><meta property="og:video:secure_url" content="' + escHtml(mediaUrl) + '"><meta property="og:video:type" content="' + escHtml(post.media.mime || 'video/mp4') + '">'
    : isImage ? '<meta property="og:image" content="' + escHtml(mediaUrl) + '">' : '';
  return '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + escHtml(title) + '</title><link rel="canonical" href="' + escHtml(pageUrl) + '">' +
    '<meta name="description" content="' + escHtml(desc) + '">' +
    '<meta property="og:site_name" content="قتلني"><meta property="og:title" content="' + escHtml(title) + '">' +
    '<meta property="og:description" content="' + escHtml(desc) + '"><meta property="og:url" content="' + escHtml(pageUrl) + '">' +
    '<meta property="og:type" content="' + (isVideo ? 'video.other' : 'article') + '">' + ogMedia +
    '<meta name="twitter:card" content="' + (isVideo ? 'player' : isImage ? 'summary_large_image' : 'summary') + '">' +
    '<style>*{box-sizing:border-box}body{margin:0;background:#f0f2f5;font-family:system-ui,"Segoe UI",Tahoma,Arial,sans-serif;color:#050505}.top{background:#fff;padding:12px 16px;box-shadow:0 1px 3px rgba(0,0,0,.14)}.brand{max-width:640px;margin:auto;color:#1877f2;font-size:30px;font-weight:800}.wrap{max-width:640px;margin:10px auto;padding:0 0 30px}.card{background:#fff;padding:14px;box-shadow:0 1px 2px rgba(0,0,0,.1)}@media(min-width:660px){.card{border-radius:10px}}.author{font-weight:700;font-size:17px}.time{color:#65676b;font-size:13px;margin-top:3px}p{line-height:1.8;white-space:pre-wrap;word-break:break-word;font-size:17px}video,img{display:block;width:calc(100% + 28px);max-width:none;margin:10px -14px;background:#000;max-height:75vh;object-fit:contain}.counts{color:#65676b;font-size:14px;padding:8px 2px}.acts{display:flex;gap:8px;border-top:1px solid #e4e6eb;padding-top:12px}.btn{flex:1;text-align:center;text-decoration:none;border:0;border-radius:8px;padding:12px 8px;background:#e4e6eb;color:#050505;font:inherit;font-weight:700;cursor:pointer}.btn.primary{background:#1877f2;color:#fff}.note{color:#65676b;text-align:center;line-height:1.8;padding:16px}</style></head><body>' +
    '<header class="top"><div class="brand">قتلني</div></header><main class="wrap"><article class="card">' +
    '<div class="author">' + escHtml(authorName) + '</div><div class="time">' + escHtml(date) + ' · عام</div>' +
    (post.text ? '<p>' + escHtml(post.text) + '</p>' : '') + mediaHtml +
    '<div class="counts">' + (post.likes.length ? post.likes.length + ' إعجاب · ' : '') + post.comments.length + ' تعليق · ' + (post.shares || 0) + ' مشاركة</div>' +
    '<div class="acts"><a class="btn primary" href="' + escHtml(waUrl) + '" target="_blank" rel="noopener">مشاركة واتساب</a>' +
    '<button class="btn" id="copy">نسخ الرابط</button></div>' +
    '<div class="note">ذا رابط المنشور العام على قتلني. افتح التطبيق عشان تعلّق وتتفاعل.</div>' +
    '</article></main><script>document.getElementById("copy").onclick=async function(){var u=' + JSON.stringify(pageUrl) + ';try{await navigator.clipboard.writeText(u);this.textContent="اننسخ الرابط ✅"}catch(e){prompt("انسخ الرابط",u)}};</script></body></html>';
}
function publicPostNotFound() {
  return '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>قتلني</title><style>body{margin:0;background:#f0f2f5;font-family:system-ui,Tahoma,Arial,sans-serif}.box{max-width:560px;margin:60px auto;background:#fff;border-radius:12px;padding:30px;text-align:center;line-height:1.9}h1{color:#1877f2}</style></head><body><div class="box"><h1>قتلني</h1><p>ذا المنشور ما هو موجود أو ما هو عام.</p></div></body></html>';
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  const ip = req.socket.remoteAddress || 'unknown';
  if (req.method === 'OPTIONS') return send(res, 204, {});
  try {
    if (rateLimited('all:' + ip, 300, 60000)) return send(res, 429, { error: 'طلبات كثيرة، اهدأ شوية يا سلطان' });

    if (req.method === 'GET' && pathname === '/health') {
      return send(res, 200, { ok: true, app: 'qatalni', time: now() });
    }
    if (req.method === 'GET' && pathname === '/') {
      return send(res, 200, { ok: true, app: 'قتلني', message: 'خادم تطبيق قتلني يعمل 🌴' });
    }

    /* رابط عام للمنشور/الفيديو: العام فقط، والخاص لا يظهر ولا يتسرب وسيطه */
    const publicPostMatch = pathname.match(/^\/p\/([^/]+)(\/media)?$/);
    if (publicPostMatch && req.method === 'GET') {
      let postId = publicPostMatch[1];
      try { postId = decodeURIComponent(postId); } catch (_) { return sendHtml(res, 404, publicPostNotFound()); }
      const post = db.posts.find((p) => p.id === postId);
      if (!post || (post.privacy || 'public') !== 'public') return sendHtml(res, 404, publicPostNotFound());
      if (publicPostMatch[2]) return serveMedia(req, res, post.media, true);
      return sendHtml(res, 200, publicPostPage(req, post));
    }

    /* ----- الحسابات ----- */
    if (req.method === 'POST' && pathname === '/auth/request-code') {
      if (rateLimited('code:' + ip, 10, 3600000)) return send(res, 429, { error: 'طلبت أكواد كثيرة، جرّب بعد ساعة' });
      const body = await readBody(req);
      const phone = normPhone(body.phone);
      const email = normEmail(body.email);
      if (phone && !validPhone(phone)) return send(res, 400, { error: 'اكتب رقم هاتف صحيح' });
      if (!validEmail(email)) return send(res, 400, { error: 'اكتب بريداً إلكترونياً صحيحاً' });
      const key = phone ? phone + '|' + email : email;
      const prev = db.codes.find((c) => c.key === key && !c.used);
      if (prev && now() - prev.sentAt < RESEND_COOLDOWN_MS) {
        return send(res, 429, { error: 'انتظر دقيقة قبل إعادة إرسال الكود' });
      }
      db.codes = db.codes.filter((c) => c.key !== key);
      const code = String(crypto.randomInt(100000, 1000000));
      db.codes.push({
        key, phone, email, codeHash: sha256(code + ':' + key),
        sentAt: now(), expiresAt: now() + CODE_TTL_MS, attempts: 0, used: false,
      });
      await saveDb();
      let emailed = false;
      if (SMTP.host && SMTP.from) {
        try {
          await smtpSend(email, 'كود التحقق في قتلني: ' + code,
            'أهلاً بك في تطبيق قتلني 🌴\n\nكود التحقق حقك هو: ' + code + '\nالكود صالح 10 دقائق. لا تشاركه مع أحد.');
          emailed = true;
        } catch (e) {
          console.error('SMTP send failed:', e.message);
          if (!DEV_MODE) return send(res, 502, { error: 'ما قدرنا نرسل الكود للإيميل، جرّب مرة ثانية' });
        }
      } else if (!DEV_MODE) {
        return send(res, 503, { error: 'خدمة الإيميل ما هي مضبوطة على الخادم عاد' });
      }
      if (DEV_MODE) console.log('[DEV] كود التحقق لـ ' + email + ' (' + phone + '): ' + code);
      const out = { ok: true, emailed, message: emailed ? 'أرسلنا الكود إلى إيميلك' : 'وضع التطوير: الكود في سجل الخادم' };
      if (DEV_MODE) out.devCode = code;
      return send(res, 200, out);
    }

    if (req.method === 'POST' && pathname === '/auth/verify') {
      if (rateLimited('verify:' + ip, 30, 3600000)) return send(res, 429, { error: 'محاولات كثيرة، جرّب بعد ساعة' });
      const body = await readBody(req);
      const phone = normPhone(body.phone);
      const email = normEmail(body.email);
      const code = cleanText(body.code, 6);
      if (!/^\d{6}$/.test(code)) return send(res, 400, { error: 'الكود لازم يكون 6 أرقام' });
      const key = phone ? phone + '|' + email : email;
      const rec = db.codes.find((c) => c.key === key && !c.used) || db.codes.find((c) => c.email === email && !c.used);
      if (!rec) return send(res, 400, { error: 'اطلب كوداً جديداً أولاً' });
      if (rec.expiresAt < now()) return send(res, 400, { error: 'انتهى الكود، اطلب كوداً جديداً' });
      if (rec.attempts >= MAX_CODE_ATTEMPTS) return send(res, 429, { error: 'محاولات كثيرة غلط، اطلب كوداً جديداً' });
      rec.attempts += 1;
      if (!timingSafeEqual(rec.codeHash, sha256(code + ':' + rec.key))) {
        await saveDb();
        return send(res, 401, { error: 'الكود غلط، جرّب مرة ثانية' });
      }
      rec.used = true;
      let user = db.users.find((u) => u.email === email) || (phone ? db.users.find((u) => u.phone === phone) : null);
      if (!user) {
        user = { id: uid(), phone, email, name: cleanText(body.name, 60) || 'سلطان أبو إلياس', bio: 'من تهامة، أكتب القصص وأحب الضحك 🌴', createdAt: now() };
        db.users.push(user);
        notify(user.id, 'مرحباً بك في قتلني يا سلطان 🎉 اكتب أول منشور لك.');
      } else { if (phone) user.phone = phone; user.email = email; }
      const token = issueToken(user);
      await saveDb();
      return send(res, 200, { ok: true, token, user: publicUser(user) });
    }

    const me = authUser(req, url);
    const requireAuth = () => { if (!me) { send(res, 401, { error: 'سجّل دخولك أولاً' }); return false; } return true; };

    if (req.method === 'POST' && pathname === '/auth/logout') {
      if (!requireAuth()) return;
      const token = (req.headers.authorization || '').slice(7);
      db.sessions = db.sessions.filter((s) => !timingSafeEqual(s.tokenHash, sha256(token)));
      if (token.startsWith('v2.')) {
        db.sessions.push({ tokenHash: sha256(token), userId: me.id, revoked: true, createdAt: now(), expiresAt: now() + SESSION_TTL_MS });
      }
      await saveDb();
      return send(res, 200, { ok: true });
    }
    if (req.method === 'GET' && pathname === '/me') {
      if (!requireAuth()) return;
      return send(res, 200, { user: publicUser(me) });
    }
    if (req.method === 'PATCH' && pathname === '/me') {
      if (!requireAuth()) return;
      const body = await readBody(req);
      const name = cleanText(body.name, 60);
      if (name) me.name = name;
      if (body.bio != null) me.bio = cleanText(body.bio, 300);
      await saveDb();
      return send(res, 200, { user: publicUser(me), token: issueToken(me) });
    }

    /* ----- المنشورات ----- */
    if (req.method === 'GET' && pathname === '/posts') {
      if (!requireAuth()) return;
      const q = cleanText(url.searchParams.get('q') || '', 100);
      let posts = [...db.posts].filter((p) => (p.privacy || 'public') !== 'onlyme' || p.authorId === me.id).sort((a, b) => b.time - a.time);
      if (q) posts = posts.filter((p) => p.text.includes(q) ||
        (db.users.find((u) => u.id === p.authorId) || {}).name?.includes(q));
      const light = url.searchParams.get('light') === '1';
      return send(res, 200, { posts: posts.slice(0, 200).map((p) => postView(p, me, light)) });
    }
    if (req.method === 'POST' && pathname === '/posts') {
      if (!requireAuth()) return;
      if (rateLimited('post:' + me.id, 60, 3600000)) return send(res, 429, { error: 'منشورات كثيرة، اهدأ شوية' });
      const body = await readBody(req, MAX_POST_BODY);
      const text = cleanText(body.text, 5000);
      const media = cleanMedia(body.media);
      if (media && media.error) return send(res, 400, { error: media.error });
      if (!text && !media) return send(res, 400, { error: 'اكتب شي أو أرفق صورة أو فيديو أولاً' });
      const BGS = ['sunset','ocean','grape','palm','night','rose','gold','teal','red','violet'];
      const post = {
        id: uid(), authorId: me.id, text, feeling: cleanText(body.feeling, 40), media: media || null,
        bg: BGS.includes(body.bg) ? body.bg : '', location: cleanText(body.location, 80),
        activity: cleanText(body.activity, 80), tags: cleanText(body.tags, 120),
        privacy: ['public','onlyme'].includes(body.privacy) ? body.privacy : 'public',
        time: now(), likes: [], reactions: {}, myReactions: {}, saves: [], comments: [], shares: 0,
        sharedFrom: cleanText(body.sharedFrom, 100),
      };
      db.posts.unshift(post);
      await saveDb();
      return send(res, 201, { post: postView(post, me, true) });
    }
    const postMatch = pathname.match(/^\/posts\/([^/]+)(\/(react|comments|save|media|share))?$/);
    if (postMatch) {
      if (!requireAuth()) return;
      const post = db.posts.find((p) => p.id === postMatch[1]);
      if (!post) return send(res, 404, { error: 'المنشور ما هو موجود' });
      const action = postMatch[3];
      if (req.method === 'GET' && action === 'media') {
        if ((post.privacy || 'public') === 'onlyme' && post.authorId !== me.id) return send(res, 403, { error: 'ذا المنشور خاص' });
        return serveMedia(req, res, post.media);
      }
      if (req.method === 'DELETE' && !action) {
        if (post.authorId !== me.id) return send(res, 403, { error: 'ما تقدر تحذف منشور غيرك' });
        db.posts = db.posts.filter((p) => p.id !== post.id);
        await saveDb();
        return send(res, 200, { ok: true });
      }
      if (req.method === 'PATCH' && !action) {
        if (post.authorId !== me.id) return send(res, 403, { error: 'ما تقدر تعدل منشور غيرك' });
        const body = await readBody(req);
        const text = cleanText(body.text, 5000);
        if (!text && !post.media) return send(res, 400, { error: 'اكتب شي أولاً' });
        post.text = text;
        if (body.feeling != null) post.feeling = cleanText(body.feeling, 40);
        await saveDb();
        return send(res, 200, { post: postView(post, me) });
      }
      if (req.method === 'POST' && action === 'react') {
        const body = await readBody(req);
        if (body.like) {
          const i = post.likes.indexOf(me.id);
          if (i >= 0) post.likes.splice(i, 1); else post.likes.push(me.id);
        } else {
          const emoji = cleanText(body.emoji, 8);
          if (!['❤️', '😂', '😮', '👍'].includes(emoji)) return send(res, 400, { error: 'تفاعل غير معروف' });
          const old = post.myReactions[me.id];
          if (old) post.reactions[old] = Math.max(0, (post.reactions[old] || 1) - 1);
          if (old === emoji) delete post.myReactions[me.id];
          else { post.myReactions[me.id] = emoji; post.reactions[emoji] = (post.reactions[emoji] || 0) + 1; }
        }
        await saveDb();
        return send(res, 200, { post: postView(post, me) });
      }
      if (req.method === 'POST' && action === 'save') {
        const i = post.saves.indexOf(me.id);
        if (i >= 0) post.saves.splice(i, 1); else post.saves.push(me.id);
        await saveDb();
        return send(res, 200, { post: postView(post, me) });
      }

      if (req.method === 'POST' && action === 'share') {
        if ((post.privacy || 'public') === 'onlyme' && post.authorId !== me.id) return send(res, 403, { error: 'ذا المنشور خاص' });
        post.shares = (post.shares || 0) + 1;
        await saveDb();
        return send(res, 200, { ok: true, shares: post.shares, post: postView(post, me, true) });
      }
      if (req.method === 'POST' && action === 'comments') {
        if (rateLimited('comment:' + me.id, 120, 3600000)) return send(res, 429, { error: 'تعليقات كثيرة، اهدأ شوية' });
        const body = await readBody(req);
        const text = cleanText(body.text, 1000);
        if (!text) return send(res, 400, { error: 'اكتب تعليقك أولاً' });
        post.comments.push({ id: uid(), authorId: me.id, text, time: now() });
        if (post.authorId !== me.id) notify(post.authorId, me.name + ' علّق على منشورك 💬');
        await saveDb();
        return send(res, 201, { post: postView(post, me) });
      }
    }

    /* ----- القصص ----- */
    if (req.method === 'GET' && pathname === '/stories') {
      if (!requireAuth()) return;
      const fresh = db.stories.filter((s) => now() - s.time < 86400000)
        .sort((a, b) => b.time - a.time)
        .map((s) => {
          const u = db.users.find((x) => x.id === s.authorId);
          return { id: s.id, authorId: s.authorId, author: u ? u.name : 'مستخدم', text: s.text, media: mediaMeta(s.media), time: s.time };
        });
      return send(res, 200, { stories: fresh });
    }
    if (req.method === 'POST' && pathname === '/stories') {
      if (!requireAuth()) return;
      const body = await readBody(req, MAX_POST_BODY);
      const text = cleanText(body.text, 1000);
      const media = cleanMedia(body.media);
      if (media && media.error) return send(res, 400, { error: media.error });
      if (!text && !media) return send(res, 400, { error: 'اكتب قصتك أو أرفق صورة أو فيديو أولاً' });
      const story = { id: uid(), authorId: me.id, text, media: media || null, time: now() };
      db.stories.unshift(story);
      db.stories = db.stories.filter((s) => now() - s.time < 86400000);
      await saveDb();
      return send(res, 201, { story: { id: story.id, authorId: story.authorId, author: me.name, text: story.text, media: mediaMeta(story.media), time: story.time } });
    }
    const storyMediaMatch = pathname.match(/^\/stories\/([^/]+)\/media$/);
    if (storyMediaMatch && req.method === 'GET') {
      if (!requireAuth()) return;
      const story = db.stories.find((s) => s.id === storyMediaMatch[1]);
      if (!story) return send(res, 404, { error: 'القصة ما هي موجودة' });
      return serveMedia(req, res, story.media);
    }
    const storyMatch = pathname.match(/^\/stories\/([^/]+)$/);
    if (storyMatch && req.method === 'DELETE') {
      if (!requireAuth()) return;
      const story = db.stories.find((s) => s.id === storyMatch[1]);
      if (!story) return send(res, 404, { error: 'القصة ما هي موجودة' });
      if (story.authorId !== me.id) return send(res, 403, { error: 'ما تقدر تحذف قصة غيرك' });
      db.stories = db.stories.filter((s) => s.id !== story.id);
      await saveDb();
      return send(res, 200, { ok: true });
    }

    /* ----- التنبيهات ----- */
    if (req.method === 'GET' && pathname === '/notifications') {
      if (!requireAuth()) return;
      return send(res, 200, { notifications: db.notifications.filter((n) => n.userId === me.id).slice(0, 100) });
    }
    if (req.method === 'POST' && pathname === '/notifications/read') {
      if (!requireAuth()) return;
      db.notifications.forEach((n) => { if (n.userId === me.id) n.read = true; });
      await saveDb();
      return send(res, 200, { ok: true });
    }

    return send(res, 404, { error: 'الصفحة ما هي موجودة' });
  } catch (e) {
    console.error('Error:', e.message);
    if (e.message === 'too large') return send(res, 413, { error: 'الملف كبير بزيادة. الصورة حدها 2 ميجا والفيديو 8 ميجا' });
    return send(res, 500, { error: 'صار خطأ في الخادم، جرّب مرة ثانية' });
  }
});

server.requestTimeout = 0;
server.headersTimeout = 120000;
server.timeout = 0;
if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log('خادم قتلني يعمل على http://' + HOST + ':' + PORT + (DEV_MODE ? ' (وضع التطوير)' : ''));
    if (!SMTP.host) console.log('تنبيه: SMTP ما هو مضبوط، أكواد الإيميل ما بتنرسل صدق.');
  });
}
module.exports = server;
