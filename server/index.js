import express from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db } from './db.js';
import { aiReady } from './ai.js';
import { send, otpEmail, verifyMail, mailReady, layout, APP_URL } from './mail.js';
import { scan, normalizeUrl } from './scan.js';
import { startMarketing } from './marketing.js';
import { createOrder, ownerOrder, processPayment, retryFull, payReady, payMode, PRICE } from './payments.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // خلف بروكسي الاستضافة (Render): عنوان الزائر الحقيقي وحدود الطلبات
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'strict-origin-when-cross-origin' });
  next();
});
app.use(express.static(path.join(root, 'public'), { extensions: ['html'] }));

// ---------- أدوات ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const now = () => Date.now();
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,}$/i;
const cleanEmail = e => String(e || '').trim().toLowerCase();

function hashPass(p) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString('hex')}:${crypto.scryptSync(p, salt, 64).toString('hex')}`;
}
function checkPass(p, stored) {
  const [salt, hash] = stored.split(':');
  const got = crypto.scryptSync(p, Buffer.from(salt, 'hex'), 64);
  return crypto.timingSafeEqual(got, Buffer.from(hash, 'hex'));
}

// حد بسيط للطلبات لكل IP+مفتاح
const hits = new Map();
function limited(key, max, windowMs) {
  const t = now(), arr = (hits.get(key) || []).filter(x => t - x < windowMs);
  arr.push(t); hits.set(key, arr);
  return arr.length > max;
}
setInterval(() => { const t = now(); for (const [k, v] of hits) if (!v.some(x => t - x < 3600_000)) hits.delete(k); }, 600_000).unref();

const fail = (res, status, msg, extra = {}) => res.status(status).json({ ok: false, error: msg, ...extra });

// ---------- رموز التحقق ----------
const OTP_TTL = 10 * 60 * 1000, RESEND_GAP = 60 * 1000;
// وضع العرض: بدون SMTP يظهر الرمز في الصفحة بدل الإيميل (للتجربة فقط — أطفئه عند الإطلاق الحقيقي)
const DEMO = !mailReady && process.env.DEMO_SHOW_CODE === '1';
// حسابات المالك: فحص شامل مجاني. معطّل في وضع العرض لأن أي شخص يستطيع فيه التسجيل ببريد غيره.
const OWNERS = new Set((process.env.OWNER_EMAILS || '').split(',').map(cleanEmail).filter(Boolean));
const isOwner = u => !DEMO && OWNERS.has(u.email);

async function issueOtp(user, purpose) {
  const last = db.prepare('SELECT created_at FROM otps WHERE email = ? AND purpose = ? ORDER BY id DESC LIMIT 1').get(user.email, purpose);
  if (last && now() - last.created_at < RESEND_GAP) {
    return { wait: Math.ceil((RESEND_GAP - (now() - last.created_at)) / 1000) };
  }
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  db.prepare('DELETE FROM otps WHERE email = ? AND purpose = ?').run(user.email, purpose);
  db.prepare('INSERT INTO otps (email, purpose, code_hash, expires_at, created_at) VALUES (?,?,?,?,?)')
    .run(user.email, purpose, sha(`${user.email}:${purpose}:${code}`), now() + OTP_TTL, now());
  const m = otpEmail(user.name, code, purpose);
  await send(user.email, m.subject, m.html, m.text);
  return { sent: true, demo: DEMO ? code : undefined };
}

function consumeOtp(email, purpose, code) {
  const row = db.prepare('SELECT * FROM otps WHERE email = ? AND purpose = ? ORDER BY id DESC LIMIT 1').get(email, purpose);
  if (!row || row.expires_at < now()) return 'expired';
  if (row.attempts >= 5) return 'locked';
  const ok = crypto.timingSafeEqual(Buffer.from(row.code_hash), Buffer.from(sha(`${email}:${purpose}:${String(code).trim()}`)));
  if (!ok) { db.prepare('UPDATE otps SET attempts = attempts + 1 WHERE id = ?').run(row.id); return 'wrong'; }
  db.prepare('DELETE FROM otps WHERE id = ?').run(row.id);
  return 'ok';
}

// ---------- الجلسات ----------
const SESSION_TTL = 180 * 24 * 3600 * 1000;
const cookie = (name, value, age) => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${APP_URL.startsWith('https') ? '; Secure' : ''}`;
// هوية الجهاز: كوكي مشفّر (AES-256-GCM) يعيد الحساب والجلسة إذا مسحت الاستضافة قاعدة البيانات (Render المجاني يمسحها عند النوم والنشر).
// المفتاح من SESSION_SECRET، أو يُشتق من مفتاح ثابت موجود في إعدادات الخادم.
const secretSrc = process.env.SESSION_SECRET || process.env.BREVO_API_KEY || process.env.ANTHROPIC_API_KEY || crypto.randomBytes(32).toString('hex');
const DEVICE_KEY = crypto.createHmac('sha256', secretSrc).update('vero-device-v1').digest();
function sealDevice(u) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', DEVICE_KEY, iv);
  const body = Buffer.concat([c.update(JSON.stringify({ n: u.name, e: u.email, h: u.pass_hash, t: u.unsub_token, c: u.created_at, x: now() + SESSION_TTL }), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString('base64url');
}
function openDevice(v) {
  try {
    const b = Buffer.from(v, 'base64url'), d = crypto.createDecipheriv('aes-256-gcm', DEVICE_KEY, b.subarray(0, 12), { authTagLength: 16 });
    d.setAuthTag(b.subarray(12, 28));
    const o = JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'));
    return o.x > now() ? o : null;
  } catch { return null; }
}
// يرجع رقم المستخدم إذا كان الجهاز موثوقاً. تغيير كلمة المرور يلغي الأجهزة القديمة.
function restoreDevice(req) {
  const v = readCookie(req, 'vero_d'), d = v && openDevice(v); if (!d) return null;
  const u = db.prepare('SELECT * FROM users WHERE email = ?').get(d.e);
  if (u?.verified) return u.pass_hash === d.h ? u.id : null;
  // الرسائل الإعلانية تعود متوقفة: لا نعرف إن كان ألغاها قبل مسح البيانات
  if (u) { db.prepare('UPDATE users SET name = ?, pass_hash = ?, verified = 1, marketing = 0 WHERE id = ?').run(d.n, d.h, u.id); return u.id; }
  return Number(db.prepare('INSERT INTO users (name, email, pass_hash, verified, marketing, unsub_token, created_at) VALUES (?,?,?,1,0,?,?)').run(d.n, d.e, d.h, d.t, d.c).lastInsertRowid);
}
function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)').run(sha(token), userId, now() + SESSION_TTL);
  res.append('Set-Cookie', cookie('vero', token, SESSION_TTL / 1000));
  res.append('Set-Cookie', cookie('vero_d', sealDevice(db.prepare('SELECT * FROM users WHERE id = ?').get(userId)), SESSION_TTL / 1000));
}
const readCookie = (req, n) => (req.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(n + '='))?.slice(n.length + 1);
const getToken = req => readCookie(req, 'vero');
function auth(req, res, next) {
  const t = getToken(req);
  const s = t && db.prepare('SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?').get(sha(t), now());
  let uid = s?.user_id;
  if (!uid && (uid = restoreDevice(req))) startSession(res, uid);
  const u = uid && db.prepare('SELECT id, name, email, marketing FROM users WHERE id = ?').get(uid);
  if (!u) return fail(res, 401, 'سجّل الدخول أولاً.');
  req.user = u; next();
}
const otpMsg = { expired: 'انتهت صلاحية الرمز، اطلب رمزاً جديداً.', locked: 'محاولات كثيرة خاطئة، اطلب رمزاً جديداً.', wrong: 'الرمز غير صحيح.' };

// ---------- الحسابات ----------
app.post('/api/signup', async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60);
  const email = cleanEmail(req.body.email);
  const pass = String(req.body.password || '');
  if (name.length < 2) return fail(res, 400, 'اكتب اسمك.');
  if (!EMAIL_RE.test(email)) return fail(res, 400, 'البريد الإلكتروني غير صحيح.');
  if (pass.length < 8 || !/\d/.test(pass)) return fail(res, 400, 'كلمة المرور 8 أحرف على الأقل وفيها رقم.');
  if (!req.body.terms) return fail(res, 400, 'يلزم الموافقة على الشروط وسياسة الخصوصية.');
  if (limited(`send:${req.ip}`, 8, 3600_000)) return fail(res, 429, 'طلبات كثيرة، حاول بعد قليل.');
  const existing = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (existing?.verified) return fail(res, 409, 'هذا البريد مسجّل مسبقاً، سجّل الدخول.');
  const mk = req.body.marketing ? 1 : 0;
  if (existing) db.prepare('UPDATE users SET name = ?, pass_hash = ?, marketing = ? WHERE id = ?').run(name, hashPass(pass), mk, existing.id);
  else db.prepare('INSERT INTO users (name, email, pass_hash, marketing, unsub_token, created_at) VALUES (?,?,?,?,?,?)')
    .run(name, email, hashPass(pass), mk, crypto.randomBytes(18).toString('base64url'), now());
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  try { const r = await issueOtp(user, 'verify'); res.json({ ok: true, email, purpose: 'verify', wait: r.wait, demo: r.demo }); }
  catch (e) { console.error('[mail]', e.message); fail(res, 502, 'تعذّر إرسال الإيميل، تأكد من البريد وحاول مرة ثانية.'); }
});

app.post('/api/login', async (req, res) => {
  const email = cleanEmail(req.body.email), pass = String(req.body.password || '');
  if (limited(`login:${req.ip}`, 15, 900_000)) return fail(res, 429, 'محاولات كثيرة، حاول بعد 15 دقيقة.');
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !checkPass(pass, user.pass_hash)) return fail(res, 401, 'البريد أو كلمة المرور غير صحيحة.');
  const purpose = user.verified ? 'login' : 'verify';
  try { const r = await issueOtp(user, purpose); res.json({ ok: true, email, purpose, wait: r.wait, demo: r.demo }); }
  catch (e) { console.error('[mail]', e.message); fail(res, 502, 'تعذّر إرسال الإيميل، حاول مرة ثانية.'); }
});

app.post('/api/verify', (req, res) => {
  const email = cleanEmail(req.body.email), purpose = req.body.purpose === 'login' ? 'login' : 'verify';
  if (limited(`verify:${email}`, 10, 900_000)) return fail(res, 429, 'محاولات كثيرة، حاول بعد قليل.');
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return fail(res, 400, 'الرمز غير صحيح.');
  const r = consumeOtp(email, purpose, req.body.code);
  if (r !== 'ok') return fail(res, 400, otpMsg[r]);
  if (!user.verified) db.prepare('UPDATE users SET verified = 1 WHERE id = ?').run(user.id);
  startSession(res, user.id);
  res.json({ ok: true, user: { name: user.name, email: user.email, owner: isOwner(user) } });
});

app.post('/api/resend', async (req, res) => {
  const email = cleanEmail(req.body.email), purpose = ['login', 'reset'].includes(req.body.purpose) ? req.body.purpose : 'verify';
  if (limited(`send:${req.ip}`, 8, 3600_000)) return fail(res, 429, 'طلبات كثيرة، حاول بعد قليل.');
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.json({ ok: true });
  try { const r = await issueOtp(user, purpose); res.json({ ok: true, wait: r.wait, demo: r.demo }); }
  catch { fail(res, 502, 'تعذّر إرسال الإيميل.'); }
});

app.post('/api/forgot', async (req, res) => {
  const email = cleanEmail(req.body.email);
  if (limited(`send:${req.ip}`, 8, 3600_000)) return fail(res, 429, 'طلبات كثيرة، حاول بعد قليل.');
  const user = db.prepare('SELECT * FROM users WHERE email = ? AND verified = 1').get(email);
  let demo; if (user) { try { demo = (await issueOtp(user, 'reset')).demo; } catch { } }
  res.json({ ok: true, email, purpose: 'reset', demo }); // نفس الرد دائماً حتى لا نكشف وجود الحساب
});

app.post('/api/reset', (req, res) => {
  const email = cleanEmail(req.body.email), pass = String(req.body.password || '');
  if (pass.length < 8 || !/\d/.test(pass)) return fail(res, 400, 'كلمة المرور 8 أحرف على الأقل وفيها رقم.');
  if (limited(`verify:${email}`, 10, 900_000)) return fail(res, 429, 'محاولات كثيرة، حاول بعد قليل.');
  const r = consumeOtp(email, 'reset', req.body.code);
  if (r !== 'ok') return fail(res, 400, otpMsg[r]);
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?').run(hashPass(pass), user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  startSession(res, user.id);
  res.json({ ok: true, user: { name: user.name, email: user.email, owner: isOwner(user) } });
});

app.post('/api/logout', (req, res) => {
  const t = getToken(req); if (t) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha(t));
  res.append('Set-Cookie', cookie('vero', '', 0));
  res.append('Set-Cookie', cookie('vero_d', '', 0));
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => res.json({ ok: true, user: { ...req.user, owner: isOwner(req.user) } }));

app.post('/api/preferences', auth, (req, res) => {
  db.prepare('UPDATE users SET marketing = ? WHERE id = ?').run(req.body.marketing ? 1 : 0, req.user.id);
  res.json({ ok: true });
});

// ---------- الفحص ----------
app.post('/api/scan', auth, async (req, res) => {
  if (limited(`scan:${req.user.id}`, 10, 3600_000)) return fail(res, 429, 'وصلت حد الفحوصات لهذه الساعة (10). حاول لاحقاً.');
  try {
    const result = await scan(req.body.url);
    const id = db.prepare('INSERT INTO scans (user_id, url, score, result, created_at) VALUES (?,?,?,?,?)')
      .run(req.user.id, result.url, result.score, JSON.stringify(result), now()).lastInsertRowid;
    res.json({ ok: true, id: Number(id), result });
  } catch (e) {
    const msg = { BAD_URL: 'الرابط غير صحيح.', BLOCKED_PRIVATE: 'لا يمكن فحص عناوين داخلية أو خاصة.', UNREACHABLE: 'تعذّر الوصول للموقع. تأكد أنه يعمل ومتاح للعامة.', SITE_ERROR: `الموقع رد على الفحص بخطأ (${e.status}). إما أنه لا يعمل، أو أن الحماية تمنع أدوات الفحص.`, TOO_MANY_REDIRECTS: 'الموقع فيه تحويلات كثيرة متتالية.' }[e.message];
    if (!msg) console.error('[scan]', e);
    fail(res, 400, msg || 'تعذّر فحص الموقع.');
  }
});

// ---------- الدفع (Moyasar) والفحص الشامل ----------
app.get('/api/config', (req, res) => res.json({ ok: true, pay: payReady, price: PRICE, mode: payMode }));

app.post('/api/orders', auth, (req, res) => {
  if (isOwner(req.user)) {
    let u; try { u = normalizeUrl(req.body.url); } catch { return fail(res, 400, 'الرابط غير صحيح.'); }
    if (limited(`owner:${req.user.id}`, 10, 3600_000)) return fail(res, 429, 'وصلت حد الفحوصات الشاملة لهذه الساعة (10).');
    return res.json({ ok: true, ...ownerOrder(req.user.id, u.href) });
  }
  if (!payReady) return fail(res, 503, 'بوابة الدفع غير مُعدّة بعد.');
  let u; try { u = normalizeUrl(req.body.url); } catch { return fail(res, 400, 'اكتب رابط موقع صحيح أولاً.'); }
  if (limited(`order:${req.user.id}`, 20, 3600_000)) return fail(res, 429, 'طلبات كثيرة، حاول بعد قليل.');
  res.json({ ok: true, ...createOrder(req.user.id, u.href) });
});

// Moyasar يرجع المستخدم هنا بعد الدفع ومعه ?id=<payment id>
app.get('/payment/callback', async (req, res) => {
  try {
    const r = await processPayment(req.query.id);
    if (r.ok) return res.redirect(`/?order=${r.order.id}#dashboard`);
    const msg = r.message || { failed: 'تم رفض الدفع', AMOUNT_MISMATCH: 'مبلغ غير مطابق', ORDER_NOT_FOUND: 'الطلب غير موجود' }[r.reason] || 'لم يكتمل الدفع';
    res.redirect(`/?payfail=${encodeURIComponent(msg)}#dashboard`);
  } catch (e) {
    console.error('[pay] callback', e.message);
    res.redirect(`/?payfail=${encodeURIComponent('تعذّر التحقق من الدفع، تواصل معنا إذا خُصم المبلغ.')}#dashboard`);
  }
});

// Webhook من Moyasar (احتياط لو أغلق المستخدم الصفحة قبل الرجوع). نعيد جلب الدفع من Moyasar ولا نثق بالجسم.
app.post('/api/moyasar/webhook', async (req, res) => {
  const secret = process.env.MOYASAR_WEBHOOK_SECRET;
  if (secret && req.body?.secret_token !== secret) return res.status(401).end();
  const id = req.body?.data?.id;
  if (id) { try { await processPayment(id); } catch (e) { console.error('[pay] webhook', e.message); } }
  res.status(200).json({ ok: true });
});

app.get('/api/orders', auth, (req, res) => {
  const orders = db.prepare("SELECT id, url, amount, status, pay_method, scan_id, created_at FROM orders WHERE user_id = ? AND status != 'pending' ORDER BY created_at DESC LIMIT 30").all(req.user.id);
  res.json({ ok: true, orders });
});
app.get('/api/orders/:id', auth, (req, res) => {
  const o = db.prepare('SELECT id, url, status, scan_id, amount, paid_at FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!o) return fail(res, 404, 'الطلب غير موجود.');
  const result = o.scan_id ? JSON.parse(db.prepare('SELECT result FROM scans WHERE id = ?').get(o.scan_id).result) : null;
  res.json({ ok: true, order: o, result });
});

app.post('/api/orders/:id/retry', auth, (req, res) => {
  const o = db.prepare("SELECT * FROM orders WHERE id = ? AND user_id = ? AND status = 'scan_failed'").get(req.params.id, req.user.id);
  if (!o) return fail(res, 400, 'لا يمكن إعادة هذا الطلب.');
  retryFull(o.id); res.json({ ok: true });
});

app.get('/api/scans', auth, (req, res) => {
  const rows = db.prepare('SELECT id, url, score, kind, created_at FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 30').all(req.user.id);
  res.json({ ok: true, scans: rows });
});
app.get('/api/scans/:id', auth, (req, res) => {
  const r = db.prepare('SELECT result FROM scans WHERE id = ? AND user_id = ?').get(Number(req.params.id), req.user.id);
  if (!r) return fail(res, 404, 'غير موجود.');
  res.json({ ok: true, result: JSON.parse(r.result) });
});

// ---------- إلغاء الاشتراك من الإيميلات الإعلانية ----------
app.get('/unsubscribe', (req, res) => {
  const t = String(req.query.t || '');
  const r = t && db.prepare('UPDATE users SET marketing = 0 WHERE unsub_token = ?').run(t);
  const ok = r && r.changes > 0;
  res.type('html').send(layout({ title: ok ? 'تم إلغاء اشتراكك' : 'الرابط غير صالح',
    body: `<p style="font-size:16px;line-height:1.9;color:#C9D1CD">${ok ? 'لن تصلك رسائل إعلانية من VERO بعد الآن. رسائل رموز التحقق ستستمر عند تسجيل الدخول.' : 'تأكد من الرابط في الإيميل.'}</p>` }));
});

app.use('/api', (req, res) => fail(res, 404, 'غير موجود.'));

const port = Number(process.env.PORT || 3000);
app.listen(port, async () => {
  console.log(`\nVERO يعمل على http://localhost:${port}`);
  if (DEMO) console.log('[demo] وضع العرض مفعّل: رموز التحقق تظهر في الصفحة.');
  if (!mailReady) console.log('[mail] تنبيه: SMTP غير مُعد في .env — الرموز ستظهر هنا في الطرفية بدل الإيميل.');
  else console.log(await verifyMail() ? '[mail] SMTP جاهز ✓' : '[mail] SMTP مُعد لكن الاتصال فشل — راجع القيم في .env');
  console.log(payReady ? `[pay] Moyasar جاهز (${payMode === 'live' ? 'حقيقي' : 'وضع التجربة'}) — السعر ${PRICE / 100} ر.س` : '[pay] تنبيه: مفاتيح Moyasar غير موجودة في .env — زر الدفع معطّل.');
  console.log(aiReady ? '[ai] تحليل الذكاء الاصطناعي مفعّل في الفحص الشامل.' : '[ai] تنبيه: ANTHROPIC_API_KEY غير موجود — الفحص الشامل يعمل بدون تحليل الذكاء الاصطناعي.');
  startMarketing();
});
