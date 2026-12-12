'use strict';
/*
  Pixora server. No npm packages needed, only Node 18 or newer.
  - Serves the storefront from ./public
  - Generates and checks one-time codes (OTP) and sends them by SMS or email
  - Keeps customer accounts and login sessions in ./data
  - Staff API for viewing, editing and deleting customers
*/
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/* ---------- .env ---------- */
(function loadEnv() {
  const f = path.join(__dirname, '.env');
  if (!fs.existsSync(f)) return;
  for (const line of fs.readFileSync(f, 'utf8').split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    let v = m[2];
    if (/^(["']).*\1$/.test(v)) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    if (!(m[1] in process.env)) process.env[m[1]] = v;
  }
})();

const E = process.env;
const CFG = {
  port: parseInt(E.PORT, 10) || 3000,
  host: E.HOST || '127.0.0.1',
  publicUrl: (E.PUBLIC_URL || '').replace(/\/$/, ''),
  trustProxy: E.TRUST_PROXY === '1',
  sms: (E.SMS_PROVIDER || 'console').toLowerCase(),
  email: (E.EMAIL_PROVIDER || 'console').toLowerCase(),
  cc: (E.DEFAULT_COUNTRY_CODE || '91').replace(/\D/g, '') || '91',
  brand: E.BRAND_NAME || 'Pixora',
  adminPass: E.ADMIN_PASSCODE || '',
  otpTtl: 5 * 60 * 1000,
  otpTries: 5,
  otpCooldown: 30 * 1000,
  sessionDays: 30,
  adminHours: 8
};
const SECURE = CFG.publicUrl.startsWith('https://');

/* ---------- startup checks ---------- */
(function checkConfig() {
  const need = {
    twilio: ['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN'],
    msg91: ['MSG91_AUTH_KEY', 'MSG91_TEMPLATE_ID'],
    resend: ['RESEND_API_KEY', 'RESEND_FROM']
  };
  const problems = [];
  if (!['console', 'twilio', 'msg91'].includes(CFG.sms)) problems.push('SMS_PROVIDER must be console, twilio or msg91.');
  if (!['console', 'resend'].includes(CFG.email)) problems.push('EMAIL_PROVIDER must be console or resend.');
  for (const p of [CFG.sms, CFG.email]) (need[p] || []).forEach(k => { if (!E[k]) problems.push(`${k} is missing in .env (needed for ${p}).`); });
  if (CFG.sms === 'twilio' && !E.TWILIO_MESSAGING_SERVICE_SID && !E.TWILIO_FROM) problems.push('Set TWILIO_MESSAGING_SERVICE_SID or TWILIO_FROM in .env.');
  if (problems.length) {
    console.error('\nPixora cannot start:\n' + problems.map(p => '  - ' + p).join('\n') + '\n');
    process.exit(1);
  }
})();

/* ---------- storage ---------- */
const DATA = path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });
function readJson(name, def) {
  try { return JSON.parse(fs.readFileSync(path.join(DATA, name), 'utf8')); } catch (e) { return def; }
}
function writeJson(name, val) {
  const p = path.join(DATA, name), t = p + '.tmp';
  fs.writeFileSync(t, JSON.stringify(val, null, 2), { mode: 0o600 });
  fs.renameSync(t, p);
}
let users = readJson('users.json', []);
let sessions = readJson('sessions.json', {});
let secret = (readJson('secret.json', {}) || {}).key;
if (!secret) { secret = crypto.randomBytes(32).toString('hex'); writeJson('secret.json', { key: secret }); }
const saveUsers = () => writeJson('users.json', users);
const saveSessions = () => writeJson('sessions.json', sessions);

/* ---------- helpers ---------- */
const h256 = s => crypto.createHash('sha256').update(s).digest('hex');
const hmac = s => crypto.createHmac('sha256', secret).update(s).digest('hex');
function safeEqual(a, b) {
  const x = Buffer.from(h256(String(a))), y = Buffer.from(h256(String(b)));
  return crypto.timingSafeEqual(x, y);
}
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/;
function parseId(v) {
  v = String(v == null ? '' : v).trim();
  if (v.length <= 254 && EMAIL_RE.test(v)) return { type: 'email', id: v.toLowerCase() };
  const d = v.replace(/[\s-]/g, '').replace(/^(\+91|91|0)(?=\d{10}$)/, '');
  if (/^[6-9]\d{9}$/.test(d)) return { type: 'phone', id: d };
  return null;
}
function maskId(p) {
  if (p.type === 'phone') return '+' + CFG.cc + ' ******' + p.id.slice(-4);
  const [a, b] = p.id.split('@');
  return a.slice(0, 1) + '***@' + b;
}
const cleanText = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
function cleanAddress(a) {
  a = a && typeof a === 'object' ? a : {};
  const pin = cleanText(a.pin, 6);
  return { line: cleanText(a.line, 120), city: cleanText(a.city, 60), state: cleanText(a.state, 60), pin: /^\d{6}$/.test(pin) ? pin : '' };
}
const pub = u => ({ id: u.id, name: u.name, email: u.email || '', phone: u.phone || '', via: u.via, address: u.address || {}, joined: u.joined });
function contactError(email, phone, exceptId) {
  if (email && !EMAIL_RE.test(email)) return 'Enter a valid email address.';
  if (phone && !/^[6-9]\d{9}$/.test(phone)) return 'Enter a 10-digit mobile number.';
  if (!email && !phone) return 'Keep at least an email or a mobile number.';
  if (email && users.some(x => x.id !== exceptId && x.email === email)) return 'Another account already uses that email.';
  if (phone && users.some(x => x.id !== exceptId && x.phone === phone)) return 'Another account already uses that mobile number.';
  return '';
}

/* ---------- rate limiting ---------- */
const hits = new Map();
// Returns 0 when allowed, otherwise the number of seconds to wait.
function limited(key, max, windowMs) {
  const now = Date.now();
  const a = (hits.get(key) || []).filter(t => now - t < windowMs);
  if (a.length >= max) { hits.set(key, a); return Math.max(1, Math.ceil((windowMs - (now - a[0])) / 1000)); }
  a.push(now); hits.set(key, a); return 0;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, a] of hits) if (!a.length || now - a[a.length - 1] > 3600e3) hits.delete(k);
  for (const [k, r] of otps) if (now > r.exp + 60e3) otps.delete(k);
  for (const [k, r] of tickets) if (now > r.exp) tickets.delete(k);
  for (const [k, exp] of adminSessions) if (now > exp) adminSessions.delete(k);
}, 60e3).unref();
function clientIp(req) {
  if (CFG.trustProxy) {
    const f = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (f) return f;
  }
  return req.socket.remoteAddress || 'unknown';
}

/* ---------- code delivery providers ---------- */
const smsText = code => `${code} is your ${CFG.brand} verification code. It is valid for 5 minutes. Do not share it with anyone.`;
const timeout = () => AbortSignal.timeout(10000);

function consoleOut(kind, to, code) {
  console.log(`\n  [${kind} to ${to}]  Your ${CFG.brand} code is  ${code}\n`);
}
async function twilioSms(phone, body) {
  const sid = E.TWILIO_ACCOUNT_SID, token = E.TWILIO_AUTH_TOKEN;
  const form = new URLSearchParams({ To: '+' + CFG.cc + phone, Body: body });
  if (E.TWILIO_MESSAGING_SERVICE_SID) form.set('MessagingServiceSid', E.TWILIO_MESSAGING_SERVICE_SID);
  else form.set('From', E.TWILIO_FROM);
  const base = E.TWILIO_API_BASE || 'https://api.twilio.com';
  const r = await fetch(`${base}/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`, {
    method: 'POST',
    headers: { Authorization: 'Basic ' + Buffer.from(sid + ':' + token).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form, signal: timeout()
  });
  if (!r.ok) throw new Error('Twilio ' + r.status + ' ' + (await r.text()).slice(0, 300));
}
async function msg91Otp(phone, code) {
  // Based on MSG91's v5 "Send OTP" API. Check your account's docs if MSG91 changes it.
  const base = E.MSG91_API_BASE || 'https://control.msg91.com';
  const u = new URL(base + '/api/v5/otp');
  u.searchParams.set('template_id', E.MSG91_TEMPLATE_ID);
  u.searchParams.set('mobile', CFG.cc + phone);
  u.searchParams.set('otp', code);
  u.searchParams.set('otp_expiry', String(CFG.otpTtl / 60000));
  const r = await fetch(u, { method: 'POST', headers: { authkey: E.MSG91_AUTH_KEY, 'Content-Type': 'application/json', Accept: 'application/json' }, body: '{}', signal: timeout() });
  const text = await r.text();
  let j = {}; try { j = JSON.parse(text); } catch (e) { /* not json */ }
  if (!r.ok || String(j.type || '').toLowerCase() === 'error') throw new Error('MSG91 ' + r.status + ' ' + text.slice(0, 300));
}
async function resendEmail(to, code) {
  const base = E.RESEND_API_BASE || 'https://api.resend.com';
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;max-width:420px"><h2 style="margin:0 0 12px">${CFG.brand}</h2><p>Your verification code is</p><p style="font-size:32px;letter-spacing:6px;font-weight:700;margin:8px 0">${code}</p><p>It is valid for 5 minutes. If you did not ask for it, you can ignore this email.</p></div>`;
  const r = await fetch(base + '/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + E.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: E.RESEND_FROM, to: [to], subject: `${code} is your ${CFG.brand} code`, html, text: smsText(code) }),
    signal: timeout()
  });
  if (!r.ok) throw new Error('Resend ' + r.status + ' ' + (await r.text()).slice(0, 300));
}
async function deliver(p, code) {
  if (p.type === 'phone') {
    if (CFG.sms === 'console') return consoleOut('SMS', '+' + CFG.cc + p.id, code);
    if (CFG.sms === 'twilio') return twilioSms(p.id, smsText(code));
    if (CFG.sms === 'msg91') return msg91Otp(p.id, code);
  } else {
    if (CFG.email === 'console') return consoleOut('EMAIL', p.id, code);
    if (CFG.email === 'resend') return resendEmail(p.id, code);
  }
  throw new Error('No provider for ' + p.type);
}
const usesConsole = type => (type === 'phone' ? CFG.sms : CFG.email) === 'console';

/* ---------- state ---------- */
const otps = new Map();      // id -> { hash, exp, tries, sentAt }
const tickets = new Map();   // ticket -> { id, type, exp }  (verified, waiting for a name)
const adminSessions = new Map(); // sha256(token) -> exp

/* ---------- http helpers ---------- */
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
};
function send(res, status, obj, cookiesOut) {
  const body = JSON.stringify(obj);
  const h = { ...SEC_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
  if (cookiesOut && cookiesOut.length) h['Set-Cookie'] = cookiesOut;
  res.writeHead(status, h);
  res.end(body);
}
const fail = (res, status, error, extra) => send(res, status, { error, ...(extra || {}) });
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > 50 * 1024) { reject(Object.assign(new Error('Request too large'), { status: 413 })); req.destroy(); return; } chunks.push(c); });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { const j = JSON.parse(Buffer.concat(chunks).toString('utf8')); resolve(j && typeof j === 'object' ? j : {}); }
      catch (e) { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}
function cookiesIn(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) { try { out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } catch (e) { /* ignore */ } }
  });
  return out;
}
const cookieOut = (name, val, maxAge) => `${name}=${encodeURIComponent(val)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${SECURE ? '; Secure' : ''}`;
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}

/* ---------- sessions ---------- */
function newSession(uid) {
  const tok = crypto.randomBytes(32).toString('base64url');
  sessions[h256(tok)] = { uid, exp: Date.now() + CFG.sessionDays * 864e5 };
  for (const k of Object.keys(sessions)) if (sessions[k].exp < Date.now()) delete sessions[k];
  saveSessions();
  return cookieOut('pixora_sid', tok, CFG.sessionDays * 86400);
}
function currentUser(req) {
  const t = cookiesIn(req).pixora_sid;
  if (!t) return null;
  const s = sessions[h256(t)];
  if (!s) return null;
  if (s.exp < Date.now()) { delete sessions[h256(t)]; saveSessions(); return null; }
  return users.find(u => u.id === s.uid) || null;
}
function dropSessionsOf(uid) {
  let changed = false;
  for (const k of Object.keys(sessions)) if (sessions[k].uid === uid) { delete sessions[k]; changed = true; }
  if (changed) saveSessions();
}
function isAdmin(req) {
  const t = cookiesIn(req).pixora_admin;
  if (!t) return false;
  const exp = adminSessions.get(h256(t));
  return !!exp && exp > Date.now();
}

/* ---------- API ---------- */
async function api(req, res, p) {
  const method = req.method;
  if (method !== 'GET' && method !== 'HEAD') {
    if (!sameOrigin(req)) return fail(res, 403, 'Blocked request.');
    if (!/^application\/json/i.test(req.headers['content-type'] || '')) return fail(res, 415, 'Send JSON.');
  }
  const ip = clientIp(req);

  if (p === '/api/config' && method === 'GET') {
    return send(res, 200, { server: true, adminEnabled: !!CFG.adminPass, sms: CFG.sms, email: CFG.email });
  }

  /* --- send a code --- */
  if (p === '/api/otp/send' && method === 'POST') {
    const body = await readBody(req);
    const id = parseId(body.id);
    if (!id) return fail(res, 400, 'Enter a valid email address or a 10-digit mobile number.');
    let wait = limited('otp:ip:' + ip, 20, 3600e3);
    if (wait) return fail(res, 429, 'Too many requests. Try again later.', { retryIn: wait });
    const prev = otps.get(id.id), now = Date.now();
    if (prev && now - prev.sentAt < CFG.otpCooldown) {
      const n = Math.ceil((CFG.otpCooldown - (now - prev.sentAt)) / 1000);
      return fail(res, 429, `Please wait ${n} seconds before asking for a new code.`, { retryIn: n });
    }
    wait = limited('otp:id:' + id.id, 5, 3600e3);
    if (wait) return fail(res, 429, 'Too many codes were requested for this contact. Try again later.', { retryIn: wait });
    const code = String(crypto.randomInt(100000, 1000000));
    otps.set(id.id, { hash: hmac(id.id + ':' + code), exp: now + CFG.otpTtl, tries: 0, sentAt: now });
    try { await deliver(id, code); }
    catch (e) {
      otps.delete(id.id);
      console.error('[otp] delivery failed:', e.message);
      return fail(res, 502, 'We could not send the code. Please try again in a moment.');
    }
    return send(res, 200, { ok: true, masked: maskId(id), type: id.type, retryIn: CFG.otpCooldown / 1000, devConsole: usesConsole(id.type) });
  }

  /* --- check a code --- */
  if (p === '/api/otp/verify' && method === 'POST') {
    const body = await readBody(req);
    const id = parseId(body.id), code = String(body.code == null ? '' : body.code).trim();
    if (!id || !/^\d{6}$/.test(code)) return fail(res, 400, 'Enter the 6-digit code.');
    const wait = limited('verify:ip:' + ip, 60, 15 * 60e3);
    if (wait) return fail(res, 429, 'Too many attempts. Try again later.', { retryIn: wait });
    const rec = otps.get(id.id);
    if (!rec) return fail(res, 400, 'Ask for a new code first.');
    if (Date.now() > rec.exp) { otps.delete(id.id); return fail(res, 400, 'This code has expired. Ask for a new one.'); }
    if (rec.tries >= CFG.otpTries) { otps.delete(id.id); return fail(res, 429, 'Too many wrong tries. Ask for a new code.'); }
    rec.tries++;
    const ok = crypto.timingSafeEqual(Buffer.from(hmac(id.id + ':' + code)), Buffer.from(rec.hash));
    if (!ok) {
      const left = CFG.otpTries - rec.tries;
      if (left <= 0) otps.delete(id.id);
      return fail(res, 400, left > 0 ? `That code is not right. ${left} ${left === 1 ? 'try' : 'tries'} left.` : 'Too many wrong tries. Ask for a new code.');
    }
    otps.delete(id.id);
    const u = users.find(x => (id.type === 'email' ? x.email === id.id : x.phone === id.id));
    if (u) return send(res, 200, { ok: true, user: pub(u) }, [newSession(u.id)]);
    const ticket = crypto.randomBytes(24).toString('hex');
    tickets.set(ticket, { id: id.id, type: id.type, exp: Date.now() + 10 * 60e3 });
    return send(res, 200, { ok: true, needName: true, ticket });
  }

  /* --- create the account after a verified code --- */
  if (p === '/api/register' && method === 'POST') {
    const body = await readBody(req);
    const t = tickets.get(String(body.ticket || ''));
    if (!t || Date.now() > t.exp) return fail(res, 400, 'Your verification expired. Start again.');
    const name = cleanText(body.name, 80);
    if (!name) return fail(res, 400, 'Enter your name.');
    if (users.some(x => (t.type === 'email' ? x.email === t.id : x.phone === t.id))) return fail(res, 409, 'An account already exists. Sign in with a new code.');
    const u = { id: 'u' + crypto.randomBytes(6).toString('hex'), name, email: t.type === 'email' ? t.id : '', phone: t.type === 'phone' ? t.id : '', via: t.type, address: {}, joined: Date.now() };
    users.push(u); saveUsers(); tickets.delete(String(body.ticket));
    return send(res, 200, { ok: true, user: pub(u) }, [newSession(u.id)]);
  }

  /* --- the signed-in customer --- */
  if (p === '/api/me' && method === 'GET') {
    const u = currentUser(req);
    return u ? send(res, 200, { user: pub(u) }) : fail(res, 401, 'Not signed in.');
  }
  if (p === '/api/me' && method === 'PUT') {
    const u = currentUser(req);
    if (!u) return fail(res, 401, 'Not signed in.');
    const b = await readBody(req);
    const name = b.name === undefined ? u.name : cleanText(b.name, 80);
    if (!name) return fail(res, 400, 'Enter your name.');
    // the contact used to sign in stays as it is
    const email = u.via === 'email' ? u.email : (b.email === undefined ? u.email : cleanText(b.email, 254).toLowerCase());
    const phone = u.via === 'phone' ? u.phone : (b.phone === undefined ? u.phone : cleanText(b.phone, 10));
    const err = contactError(email, phone, u.id);
    if (err) return fail(res, 400, err);
    u.name = name; u.email = email; u.phone = phone;
    if (b.address !== undefined) u.address = cleanAddress(b.address);
    saveUsers();
    return send(res, 200, { ok: true, user: pub(u) });
  }
  if (p === '/api/logout' && method === 'POST') {
    const t = cookiesIn(req).pixora_sid;
    if (t) { delete sessions[h256(t)]; saveSessions(); }
    return send(res, 200, { ok: true }, [cookieOut('pixora_sid', '', 0)]);
  }

  /* --- staff --- */
  if (p === '/api/admin/login' && method === 'POST') {
    if (!CFG.adminPass) return fail(res, 503, 'Staff access is off. Set ADMIN_PASSCODE in the .env file.');
    const wait = limited('admin:ip:' + ip, 5, 15 * 60e3);
    if (wait) return fail(res, 429, 'Too many attempts. Try again later.', { retryIn: wait });
    const b = await readBody(req);
    if (!safeEqual(String(b.passcode || ''), CFG.adminPass)) return fail(res, 401, 'Incorrect passcode.');
    const tok = crypto.randomBytes(32).toString('base64url');
    adminSessions.set(h256(tok), Date.now() + CFG.adminHours * 3600e3);
    return send(res, 200, { ok: true }, [cookieOut('pixora_admin', tok, CFG.adminHours * 3600)]);
  }
  if (p === '/api/admin/logout' && method === 'POST') {
    const t = cookiesIn(req).pixora_admin;
    if (t) adminSessions.delete(h256(t));
    return send(res, 200, { ok: true }, [cookieOut('pixora_admin', '', 0)]);
  }
  if (p.startsWith('/api/admin/')) {
    if (!isAdmin(req)) return fail(res, 401, 'Staff access required.');
    if (p === '/api/admin/users' && method === 'GET') {
      return send(res, 200, { users: users.map(pub).sort((a, b) => b.joined - a.joined) });
    }
    const m = p.match(/^\/api\/admin\/users\/([A-Za-z0-9]+)$/);
    if (m) {
      const u = users.find(x => x.id === m[1]);
      if (!u) return fail(res, 404, 'Customer not found.');
      if (method === 'PUT') {
        const b = await readBody(req);
        const name = cleanText(b.name, 80);
        if (!name) return fail(res, 400, 'Enter a name.');
        const email = cleanText(b.email, 254).toLowerCase(), phone = cleanText(b.phone, 10);
        const err = contactError(email, phone, u.id);
        if (err) return fail(res, 400, err);
        u.name = name; u.email = email; u.phone = phone;
        if (u.via === 'email' && !email) u.via = 'phone';
        if (u.via === 'phone' && !phone) u.via = 'email';
        u.address = cleanAddress(b.address);
        saveUsers();
        return send(res, 200, { ok: true, user: pub(u) });
      }
      if (method === 'DELETE') {
        users = users.filter(x => x.id !== u.id);
        saveUsers(); dropSessionsOf(u.id);
        return send(res, 200, { ok: true });
      }
    }
    return fail(res, 404, 'Not found.');
  }
  return fail(res, 404, 'Not found.');
}

/* ---------- static files ---------- */
const PUB = path.join(__dirname, 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.webp': 'image/webp', '.txt': 'text/plain; charset=utf-8' };
function serveStatic(req, res, p) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, SEC_HEADERS); return res.end(); }
  let rel;
  try { rel = decodeURIComponent(p); } catch (e) { res.writeHead(400, SEC_HEADERS); return res.end(); }
  if (rel === '/' || rel === '') rel = '/index.html';
  const file = path.normalize(path.join(PUB, rel));
  if (!file.startsWith(PUB + path.sep)) { res.writeHead(403, SEC_HEADERS); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { ...SEC_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Not found'); }
    const ext = path.extname(file).toLowerCase();
    res.writeHead(200, { ...SEC_HEADERS, 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600' });
    res.end(req.method === 'HEAD' ? undefined : buf);
  });
}

/* ---------- server ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const p = new URL(req.url, 'http://localhost').pathname;
    if (p.startsWith('/api/')) return await api(req, res, p);
    return serveStatic(req, res, p);
  } catch (e) {
    if (e && e.status) return fail(res, e.status, e.message);
    console.error('[error]', e);
    if (!res.headersSent) fail(res, 500, 'Something went wrong. Please try again.');
  }
});
server.requestTimeout = 30000;
server.on('error', e => {
  console.error(e.code === 'EADDRINUSE' ? `\nPort ${CFG.port} is already in use. Set a different PORT in .env.\n` : e);
  process.exit(1);
});
server.listen(CFG.port, CFG.host, () => {
  const shown = CFG.host === '0.0.0.0' ? 'localhost' : CFG.host === '127.0.0.1' ? 'localhost' : CFG.host;
  console.log(`\n  ${CFG.brand} is running\n  Open  http://${shown}:${CFG.port}\n`);
  console.log(`  SMS codes:   ${CFG.sms}${CFG.sms === 'console' ? '  (codes print in this window, nothing is sent)' : ''}`);
  console.log(`  Email codes: ${CFG.email}${CFG.email === 'console' ? '  (codes print in this window, nothing is sent)' : ''}`);
  if (!CFG.adminPass) console.log('\n  Staff access is OFF. Set ADMIN_PASSCODE in .env to turn it on.');
  else if (CFG.adminPass === 'change-this-passcode' || CFG.adminPass.length < 10) console.log('\n  Warning: choose a stronger ADMIN_PASSCODE (10 or more characters) in .env.');
  if (!SECURE && CFG.host !== '127.0.0.1') console.log('\n  Warning: serve this site over HTTPS before real customers use it.');
  console.log('');
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 2000).unref(); });
