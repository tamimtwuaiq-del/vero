// الفحص الأساسي الحقيقي: يجلب الموقع من السيرفر ويفحص الأمان والأداء والأساسيات.
// يرفض العناوين الداخلية والخاصة (حماية من SSRF) عند كل اتصال، بما فيها التحويلات.
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dns from 'node:dns';
import net from 'node:net';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { AsyncLocalStorage } from 'node:async_hooks';
import { nameOf, find, fetchAssets, inspectFiles, manifest } from './files.js';
import { aiReview } from './ai.js';

const UA = 'VERO-Scanner/0.1 (+site readiness check)';
const MAX_BODY = 2 * 1024 * 1024;

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const s = ip.toLowerCase();
  if (s.startsWith('::ffff:')) return isPrivate(s.slice(7));
  return s === '::1' || s === '::' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe80');
}

function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
    if (err) return cb(err);
    const ok = addrs.filter(a => !isPrivate(a.address));
    if (!ok.length) return cb(new Error('BLOCKED_PRIVATE'));
    if (opts.all) cb(null, ok); else cb(null, ok[0].address, ok[0].family);
  });
}

const gunzip = promisify(zlib.gunzip), inflate = promisify(zlib.inflate), unbr = promisify(zlib.brotliDecompress);
// يفك ضغط الاستجابة، بحد أقصى للحجم (حماية من القنابل المضغوطة)
async function decode(buf, enc = '') {
  const max = { maxOutputLength: 8 * 1024 * 1024 };
  try {
    if (/br/.test(enc)) buf = await unbr(buf, { ...max, finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH });
    else if (/gzip/.test(enc)) buf = await gunzip(buf, { ...max, finishFlush: zlib.constants.Z_SYNC_FLUSH });
    else if (/deflate/.test(enc)) buf = await inflate(buf, { ...max, finishFlush: zlib.constants.Z_SYNC_FLUSH });
  } catch { return ''; }
  return buf.toString('utf8');
}

// مشاكل الشهادات المكتشفة خلال فحص واحد (النطاق ← رمز الخطأ). نسجّلها في التقرير ثم نكمل قراءة الصفحات العامة.
const tlsCtx = new AsyncLocalStorage();
const inScan = fn => (...a) => tlsCtx.getStore() ? fn(...a) : tlsCtx.run(new Map(), () => fn(...a));
const CHAIN = ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY'];
const BAD_CERT = {
  CERT_HAS_EXPIRED: 'شهادة الموقع منتهية.', CERT_NOT_YET_VALID: 'تاريخ بداية الشهادة لم يحن بعد.',
  ERR_TLS_CERT_ALTNAME_INVALID: 'الشهادة صادرة لنطاق آخر ولا تشمل هذا النطاق.',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'الشهادة موقّعة ذاتياً ولا تثق بها المتصفحات.', SELF_SIGNED_CERT_IN_CHAIN: 'الشهادة صادرة من جهة لا تثق بها المتصفحات.'
};
const NO_TLS = /^(ECONNREFUSED|EPROTO|ERR_SSL_.*)$/;

export function request(url, { method = 'GET', body = true, timeout = 12000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const bare = u.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(bare) && isPrivate(bare)) return reject(new Error('BLOCKED_PRIVATE'));
    const mod = u.protocol === 'https:' ? https : http;
    const t0 = performance.now();
    const req = mod.request(u, { method, lookup: safeLookup, headers: { 'user-agent': UA, accept: 'text/html,*/*', 'accept-encoding': 'gzip, br', 'accept-language': 'ar,en;q=0.8' }, timeout, rejectUnauthorized: !tlsCtx.getStore()?.has(bare) }, res => {
      const ttfb = performance.now() - t0;
      if (!body || method === 'HEAD') { res.resume(); return resolve({ status: res.statusCode, headers: res.headers, ttfb, time: ttfb, body: '' }); }
      let size = 0; const chunks = [];
      res.on('data', c => { size += c.length; if (size <= MAX_BODY) chunks.push(c); else res.destroy(); });
      let done = false;
      const finish = async () => {
        if (done) return; done = true;
        const time = performance.now() - t0;
        resolve({ status: res.statusCode, headers: res.headers, ttfb, time, size, truncated: size > MAX_BODY, body: await decode(Buffer.concat(chunks), res.headers['content-encoding']) });
      };
      res.on('end', finish); res.on('close', finish);
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('TIMEOUT')));
    req.on('error', reject);
    req.end();
  });
}

async function follow(url, opts, hops = 5) {
  let cur = url, chain = [];
  for (let i = 0; i <= hops; i++) {
    const r = await request(cur, opts).catch(e => { e.host = new URL(cur).hostname; throw e; });
    chain.push({ url: cur, status: r.status });
    if (r.status >= 300 && r.status < 400 && r.headers.location) { cur = new URL(r.headers.location, cur).href; continue; }
    return { ...r, finalUrl: cur, chain };
  }
  throw new Error('TOO_MANY_REDIRECTS');
}

function certDays(host) {
  return new Promise(resolve => {
    safeLookup(host, {}, (err, addr) => {
      if (err) return resolve(null);
      const s = tls.connect({ host: addr, port: 443, servername: host, timeout: 8000, rejectUnauthorized: false }, () => {
        const c = s.getPeerCertificate(); s.end();
        resolve(c?.valid_to ? Math.floor((new Date(c.valid_to) - Date.now()) / 86400000) : null);
      });
      s.on('error', () => resolve(null)); s.on('timeout', () => { s.destroy(); resolve(null); });
    });
  });
}

// يفتح الموقع: تعثّر الشبكة المؤقت يُعاد مرة، وخطأ الشهادة يُسجَّل ثم نكمل القراءة
async function open(url) {
  const issues = tlsCtx.getStore();
  for (let tries = 0, certs = 0; ;) {
    try { return await follow(url, {}); }
    catch (e) {
      if (e.message === 'BLOCKED_PRIVATE' || e.message === 'TOO_MANY_REDIRECTS') throw e;
      if ((CHAIN.includes(e.code) || BAD_CERT[e.code]) && !issues.has(e.host) && certs++ < 4) { issues.set(e.host, e.code); continue; }
      if (e.code === 'ENOTFOUND' || tries++) throw e;
      await new Promise(r => setTimeout(r, 800));
    }
  }
}

export function normalizeUrl(input) {
  let s = String(input || '').trim();
  if (!s) throw new Error('BAD_URL');
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  const u = new URL(s);
  if (!['http:', 'https:'].includes(u.protocol) || !u.hostname.includes('.') || u.username || u.password) throw new Error('BAD_URL');
  if (u.port && !['80', '443'].includes(u.port)) throw new Error('BAD_URL');
  u.hash = '';
  return u;
}

const strip = h => h.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');

const LG = 'المتطلبات السعودية';
const R = {
  ecom: { t: 'نظام التجارة الإلكترونية ولائحته', u: 'https://mc.gov.sa/ERECS/Documents/ERECS.pdf' },
  cpl: n => ({ t: `نظام حماية المستهلك الجديد، المادة ${n} (يسري بعد 180 يوماً من نشره في 27-11-2026)`, u: 'https://www.uqn.gov.sa/decisions-and-regulations/4002491' }),
  pdpl: { t: 'نظام حماية البيانات الشخصية، المادة 12', u: 'https://www.uqn.gov.sa/details?p=18347' }
};
// html: يبحث في الكود أيضاً (شعارات وروابط التوثيق والتواصل ليست نصاً)
const LEGAL = [
  { store: true, re: /(?:سجل(?:ه|ها)?\s+(?:ال)?تجاري|س\.\s?ت|commercial regist(?:ration|er)|\bC\.?R\.? ?(?:No|Number)?\b)(?:\s*[^\d٠-٩\s]){0,60}\s*[\d٠-٩]{10}(?!\d)/i, title: 'رقم السجل التجاري', level: 'critical', refs: [R.ecom],
    why: 'يلزم المتجر المقيد في السجل التجاري إظهار بيانات سجله بوضوح.', fix: 'أضف رقم السجل التجاري في تذييل كل الصفحات.' },
  { store: true, re: /المركز السعودي للأعمال|رقم التوثيق|موثق في|منصة معروف/i, html: /saudibusiness\.gov\.sa|business\.sa\b|maroof\.sa/i, title: 'التوثيق في المركز السعودي للأعمال', level: 'medium', refs: [],
    why: 'شعار أو رابط التوثيق يرفع ثقة العميل ويؤكد هوية التاجر.', fix: 'وثّق متجرك وأضف شعار التوثيق ورابطه في التذييل.' },
  { re: /سياسة الخصوصية|سياسة خصوصية|إشعار الخصوصية|privacy (?:policy|notice|statement)|\bprivacy\b/i, title: 'سياسة الخصوصية', level: 'critical', refs: [R.pdpl],
    why: 'يجب إتاحة سياسة الخصوصية قبل جمع بيانات العملاء، وتوضيح الغرض من الجمع وطريقة الحفظ وحقوق صاحب البيانات.', fix: 'انشر صفحة سياسة خصوصية واربطها من التذييل ومن نماذج التسجيل.' },
  { store: true, re: /سياس[ةه]\s+(?:ال)?(?:استرجاع|استبدال|[إا]رجاع)|(?:استبدال|استرجاع|[إا]رجاع)\s+(?:أو\s+|و\s?)(?:ال)?(?:استرجاع|استبدال|[إا]رجاع)|refund policy|return(?:s)? (?:policy|&|and)|\breturns\b/i, html: /href=[\"'][^\"'?]*\/[\w-]*(?:refund|returns|return-)[\w-]*/i, title: 'سياسة الاسترجاع والاستبدال', level: 'critical', refs: [R.ecom, R.cpl('28 و37 و40')],
    why: 'يلزم المتجر توضيح أحكام الاسترجاع والاستبدال وحق الفسخ خلال 7 أيام قبل الشراء.', fix: 'أضف صفحة سياسة الاسترجاع والاستبدال واربطها من صفحة الدفع والتذييل.' },
  { re: /الشروط والأحكام|شروط الاستخدام|الأحكام والشروط|terms (?:of|and|&)|\bterms\b/i, title: 'الشروط والأحكام', level: 'medium', refs: [R.cpl('28')],
    why: 'يجب تزويد المستهلك بشروط العقد قبل التعاقد.', fix: 'أضف صفحة الشروط والأحكام.' },
  { store: true, re: /الرقم الضريبي|(?<!\d)3\d{13}3(?!\d)|(?:شامل[ةه]?|تشمل)\s+(?:قيمة\s+)?(?:ال)?ضريب|VAT (?:no|number|included|inclusive)|(?:including|incl\.?) VAT/i, title: 'الرقم الضريبي وإيضاح الضريبة', level: 'medium', refs: [],
    why: 'إذا كنت مسجلاً في ضريبة القيمة المضافة فأظهر رقمك الضريبي ووضّح أن الأسعار شاملة الضريبة.', fix: 'أضف الرقم الضريبي في التذييل وعبارة «الأسعار شاملة الضريبة».' },
  { re: /(?:\+?966|00966)[ -]?\d[\d -]{7,}|\b05\d{8}\b|\b9200\d{5}\b|[\w.+-]+@[\w-]+\.[a-z]{2,}/i, html: /href=["'](?:mailto:[^"'?]+@|tel:\+?\d|https?:\/\/(?:wa\.me|api\.whatsapp\.com)\/)/i, title: 'وسائل التواصل', level: 'medium', refs: [R.ecom, R.cpl('28 و40')],
    why: 'يجب أن يجد العميل رقماً أو بريداً مباشراً، لا مجرد عنوان «تواصل معنا».', fix: 'أضف رقم جوال أو بريد أو واتساب في صفحة التواصل والتذييل.' },
  { store: true, re: /الشحن|التوصيل|\bshipping\b|\bdelivery\b/i, title: 'سياسة الشحن والتوصيل', level: 'note', refs: [R.cpl('28 و32')],
    why: 'توضيح أحكام التوصيل ومدته مطلوب قبل الشراء للمتاجر.', fix: 'أضف صفحة الشحن والتوصيل بالمدد والأسعار.' },
  { store: true, re: /ر\.س|ريال|\bSAR\b|﷼|\u20C1/, title: 'الأسعار بالريال السعودي', level: 'note', refs: [],
    why: 'عرض الأسعار بالريال يوضح للعميل التكلفة النهائية.', fix: 'اعرض الأسعار بالريال السعودي.' }
];
// يبحث في النص الظاهر ويرجع المقتطف واسم الصفحة ورقم السطر
const STORE = /أضف\s+(?:إلى|الى|لل)\s*(?:ال)?سلة|سلة (?:التسوق|المشتريات)|إتمام الطلب|add to (?:cart|bag)|href=["'][^"']*\/(?:cart|checkout)\b|"@type"\s*:\s*"Product"|cdn\.salla\.|zid\.store|cdn\.shopify\.com|woocommerce/i;
const COLLECTS = /<input[^>]+type=["']?(?:email|tel|password)|<textarea/i;
// متطلبات المتاجر لا تُطبّق إلا على موقع فيه بيع
function legalFor(pages) {
  const store = pages.some(p => STORE.test(p.body)), collects = store || pages.some(p => COLLECTS.test(p.body));
  const list = LEGAL.filter(l => store || !l.store).map(l => store ? l
    : l.title === 'سياسة الخصوصية' ? { ...l, level: collects ? 'critical' : 'note' } : { ...l, level: 'note' });
  return { store, list };
}
function legalFind(pages, l) {
  for (const p of pages) {
    // نستبدل السكربتات والوسوم بمسافات بنفس الطول لتبقى أرقام الأسطر صحيحة
    p.visible ??= p.body.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<!--[\s\S]*?-->|<[^>]+>/gi, m => m.replace(/[^\n]/g, ' '));
    const e = find({ ...p, body: p.visible }, l.re);
    if (e) return { ...e, quote: e.quote.replace(/\s+/g, ' ') };
    const h = l.html && find(p, l.html);
    if (h) return h;
  }
  return null;
}

// يفتح الرابط بـ HEAD ثم GET قبل الحكم عليه. 403 و429 حماية من الروبوتات وليست رابطاً مكسوراً.
async function isBroken(url) {
  const dead = s => s === 404 || s === 410 || s >= 500;
  try {
    let r = await follow(url, { body: false, method: 'HEAD', timeout: 8000 });
    if (r.status >= 400) r = await follow(url, { body: false, timeout: 8000 });
    return dead(r.status) ? r.status : 0;
  } catch (e) { return ['ENOTFOUND', 'ECONNREFUSED'].includes(e.code) ? 'لا يستجيب' : 0; /* تحويل يعتمد على الكوكيز أو مهلة ليس دليلاً على عطل */ }
}

// ctx: يحتفظ بالملفات المنزّلة ليعيد الفحص الشامل استخدامها
export const scan = inScan(async function (input, ctx = {}) {
  const u = normalizeUrl(input);
  const host = u.hostname;
  const items = [];
  const add = (group, title, level, detail, fix, extra) => items.push({ group, title, level, detail, fix, ...extra });

  // 1) الاتصال الآمن
  let main, httpsErr;
  try { main = await open(`https://${host}${u.pathname}`); }
  catch (e) {
    if (e.message === 'BLOCKED_PRIVATE' || e.message === 'TOO_MANY_REDIRECTS') throw e;
    httpsErr = e;
    try { main = await open(`http://${host}${u.pathname}`); }
    catch (e2) { throw ['BLOCKED_PRIVATE', 'TOO_MANY_REDIRECTS'].includes(e2.message) ? e2 : new Error('UNREACHABLE'); }
  }
  // الحكم على الصفحة التي وصلها الزائر فعلاً، لا على أول محاولة اتصال
  const httpsOk = main.finalUrl.startsWith('https:');
  const issue = main.chain.map(c => tlsCtx.getStore().get(new URL(c.url).hostname)).filter(Boolean).sort((a, b) => CHAIN.includes(a) - CHAIN.includes(b))[0];
  // صفحة خطأ أو صفحة حماية ليست الموقع نفسه، فلا نبني عليها تقريراً
  if (main.status >= 400) throw Object.assign(new Error('SITE_ERROR'), { status: main.status });
  if (BAD_CERT[issue]) add('أمان', 'شهادة SSL غير صالحة', 'critical', `https مفعّل، لكن ${BAD_CERT[issue]} يظهر للزائر تحذير أمني قبل دخول الموقع.`, 'أصدر شهادة جديدة تشمل نطاقك من لوحة الاستضافة (Let’s Encrypt مجانية).');
  else if (httpsOk && issue) add('أمان', 'سلسلة شهادة SSL', 'medium', 'https مفعّل، لكن تعذّر ربط شهادته بجهة إصدار معروفة، والغالب أن الشهادة الوسيطة ناقصة. قد يفتح الموقع في المتصفح ويفشل في بعض الأجهزة والتطبيقات.', 'ثبّت الشهادة الوسيطة (Full chain) على الخادم.');
  else if (httpsOk) add('أمان', 'الاتصال الآمن HTTPS', 'pass', 'الموقع يعمل عبر https.');
  else if (httpsErr && !NO_TLS.test(httpsErr.code)) add('أمان', 'الاتصال الآمن HTTPS', 'note', 'تعذّر التأكد: لم يستجب https لخوادمنا بعد محاولتين، وقد تكون الحماية تمنع أدوات الفحص.', 'افتح موقعك بـ https من المتصفح. إذا فتح بدون تحذير فلا يلزمك شيء.');
  else add('أمان', 'الاتصال الآمن HTTPS', 'critical', httpsErr ? 'الخادم لا يقبل الاتصال عبر https.' : 'الموقع يحوّل الزائر من https إلى http غير الآمن.', httpsErr ? 'فعّل شهادة SSL من الاستضافة (Let’s Encrypt مجانية).' : 'أوقف التحويل إلى http من إعدادات الموقع.');

  try {
    const r = await follow(`http://${host}/`, { body: false });
    if (r.finalUrl.startsWith('https:')) add('أمان', 'التحويل من http إلى https', 'pass', 'الزائر يُحوَّل تلقائياً للاتصال الآمن.');
    else add('أمان', 'التحويل من http إلى https', 'medium', 'فتح الموقع بـ http لا يحوّل الزائر إلى https.', 'أضف تحويل 301 من http إلى https في إعدادات الاستضافة.');
  } catch { /* http مغلق تماماً = مقبول */ }

  if (httpsOk && !BAD_CERT[issue]) {
    const days = await certDays(new URL(main.finalUrl).hostname);
    if (days == null) add('أمان', 'صلاحية شهادة SSL', 'note', 'تعذّر قراءة تاريخ انتهاء الشهادة.');
    else if (days < 14) add('أمان', 'صلاحية شهادة SSL', 'critical', `الشهادة تنتهي خلال ${days} يوم.`, 'جدّد الشهادة أو فعّل التجديد التلقائي.');
    else if (days < 30) add('أمان', 'صلاحية شهادة SSL', 'medium', `الشهادة تنتهي خلال ${days} يوم.`, 'تأكد من تفعيل التجديد التلقائي.');
    else add('أمان', 'صلاحية شهادة SSL', 'pass', `الشهادة صالحة لـ ${days} يوم.`);
  }

  // 2) ترويسات الأمان
  const h = main.headers;
  const hdr = (name, title, level, fix) => h[name] ? add('أمان', title, 'pass', 'مفعّلة.') : add('أمان', title, level, 'غير موجودة في استجابة الموقع.', fix);
  if (httpsOk && !h['strict-transport-security']) add('أمان', 'ترويسة HSTS', 'medium', 'https شغّال في موقعك. الناقص إعداد إضافي اسمه HSTS يخلي المتصفح يستخدم https دائماً.', 'أضف Strict-Transport-Security: max-age=31536000');
  else if (httpsOk) hdr('strict-transport-security', 'ترويسة HSTS', 'medium', 'أضف Strict-Transport-Security: max-age=31536000; includeSubDomains');
  hdr('content-security-policy', 'سياسة أمان المحتوى CSP', 'medium', 'أضف Content-Security-Policy تحدد مصادر السكربتات المسموحة.');
  if (h['x-frame-options'] || /frame-ancestors/i.test(h['content-security-policy'] || '')) add('أمان', 'الحماية من التضمين (Clickjacking)', 'pass', 'مفعّلة.');
  else add('أمان', 'الحماية من التضمين (Clickjacking)', 'medium', 'يمكن تضمين موقعك داخل صفحات أخرى.', 'أضف X-Frame-Options: SAMEORIGIN');
  hdr('x-content-type-options', 'ترويسة X-Content-Type-Options', 'note', 'أضف X-Content-Type-Options: nosniff');
  hdr('referrer-policy', 'ترويسة Referrer-Policy', 'note', 'أضف Referrer-Policy: strict-origin-when-cross-origin');
  const leak = [h['server'], h['x-powered-by']].filter(v => v && /\d/.test(v));
  if (leak.length) add('أمان', 'كشف إصدارات البرامج', 'medium', `الموقع يكشف: ${leak.join(' · ')}`, 'أخفِ أرقام الإصدارات من ترويسات Server و X-Powered-By.');

  // 3) الأداء
  const sec = main.time / 1000;
  add('أداء', 'زمن تحميل الصفحة الرئيسية', sec < 1.5 ? 'pass' : sec < 3 ? 'medium' : 'critical', `${sec.toFixed(1)} ثانية من خوادم VERO.`, sec < 1.5 ? undefined : 'فعّل التخزين المؤقت (Cache) وضغط الصور واستخدم CDN.');
  const kb = Math.round((main.size || 0) / 1024);
  if (kb > 1500) add('أداء', 'حجم صفحة HTML', 'medium', `${kb} كيلوبايت.`, 'قلّل الكود المضمّن داخل الصفحة.');
  if (!/gzip|br|zstd/.test(h['content-encoding'] || '') && kb > 30) add('أداء', 'ضغط الاستجابة', 'note', 'الصفحة تُرسل بدون ضغط.', 'فعّل ضغط gzip أو Brotli من الاستضافة.');

  // 4) أساسيات الصفحة
  const html = main.body || '';
  const home = { url: main.finalUrl, name: nameOf(main.finalUrl), type: 'html', own: true, status: main.status, size: main.size, ms: main.time, body: html, headers: h };
  ctx.main = main; ctx.home = home;
  const title = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]?.trim();
  title ? add('أساسيات', 'عنوان الصفحة', 'pass', title.slice(0, 80)) : add('أساسيات', 'عنوان الصفحة', 'medium', 'لا يوجد وسم <title>.', 'أضف عنواناً واضحاً يظهر في نتائج البحث.');
  /<meta[^>]+name=["']?description\b/i.test(html) ? add('أساسيات', 'وصف الصفحة لمحركات البحث', 'pass', 'موجود.')
    : add('أساسيات', 'وصف الصفحة لمحركات البحث', 'note', 'لا يوجد meta description.', 'أضف وصفاً مختصراً (150 حرفاً تقريباً).');
  /<meta[^>]+name=["']?viewport\b/i.test(html) ? add('أساسيات', 'التوافق مع الجوال', 'pass', 'وسم viewport موجود.')
    : add('أساسيات', 'التوافق مع الجوال', 'critical', 'لا يوجد وسم viewport، الموقع سيظهر مصغّراً على الجوال.', 'أضف <meta name="viewport" content="width=device-width, initial-scale=1">');
  const htmlTag = (html.match(/<html[^>]*>/i) || [''])[0];
  /lang=["']?ar/i.test(htmlTag) ? add('أساسيات', 'تعريف اللغة العربية', 'pass', 'الصفحة معرّفة بالعربية.')
    : add('أساسيات', 'تعريف اللغة العربية', 'note', 'الصفحة غير معرّفة كعربية (lang="ar").', 'أضف lang="ar" dir="rtl" لوسم html إذا كان المحتوى عربياً.');
  const imgs = html.match(/<img\b[^>]*>/gi) || [];
  const noAlt = imgs.filter(t => !/\balt=/i.test(t)).length;
  if (noAlt) add('أساسيات', 'نص بديل للصور', 'note', `${noAlt} من ${imgs.length} صورة بدون نص بديل (alt).`, 'أضف وصفاً لكل صورة لمحركات البحث وقارئات الشاشة.');

  // 5) الروابط المكسورة (عينة من الروابط الداخلية)
  const origin = new URL(main.finalUrl).origin;
  const links = [...new Set((html.match(/href=["']([^"'#]+)["']/gi) || []).map(m => m.slice(6, -1)))]
    .map(l => { try { return new URL(l, main.finalUrl); } catch { return null; } })
    .filter(l => l && l.origin === origin && !/\.(png|jpe?g|gif|svg|webp|css|js|ico|pdf|zip)$/i.test(l.pathname))
    .map(l => l.href).slice(0, 15);
  const broken = [];
  await Promise.all(links.map(async l => { const b = await isBroken(l); if (b) broken.push(`${nameOf(l).replace(host, '')} (${b})`); }));
  if (!links.length) add('أساسيات', 'الروابط الداخلية', 'note', 'لم نجد روابط داخلية لفحصها في الصفحة الرئيسية.');
  else if (broken.length) add('أساسيات', 'روابط مكسورة', broken.length > 2 ? 'critical' : 'medium', `${broken.length} من ${links.length} رابط فُحص لا يعمل: ${broken.slice(0, 5).join('، ')}`, 'صحّح الروابط أو أضف تحويلات للصفحات المحذوفة.');
  else add('أساسيات', 'الروابط الداخلية', 'pass', `فحصنا ${links.length} رابط وكلها تعمل.`);

  let robots = '';
  try {
    const x = await follow(origin + '/robots.txt', { timeout: 6000 });
    if (x.status < 300 && !/html/i.test(x.headers['content-type'] || '')) { robots = x.body; add('أساسيات', 'ملف robots.txt', 'pass', 'موجود.'); }
    else if (x.status < 300 || x.status === 404) add('أساسيات', 'ملف robots.txt', 'note', 'غير موجود.', 'أضفه لمساعدة محركات البحث في أرشفة الموقع.');
  } catch { }
  // User-agent: * ثم Disallow: / يعني أن الموقع كله محجوب
  const all = robots.split(/(?=^user-agent:)/im).find(g => /^user-agent:\s*\*\s*$/im.test(g));
  if (all && /^disallow:\s*\/\s*$/im.test(all) && !/^allow:/im.test(all)) add('أساسيات', 'الموقع محجوب عن محركات البحث', 'critical', 'ملف robots.txt يمنع كل محركات البحث من كل الصفحات.', 'احذف السطر Disallow: / عند الإطلاق.', { ev: find({ name: host + '/robots.txt', body: robots }, /^disallow:\s*\/\s*$/im) });
  const declared = (robots.match(/^sitemap:\s*(\S+)/im) || [])[1];
  try {
    if (declared) add('أساسيات', 'خريطة الموقع sitemap.xml', 'pass', `معرّفة في robots.txt: ${declared}`);
    else { const x = await follow(origin + '/sitemap.xml', { body: false, timeout: 6000 }); x.status < 300 ? add('أساسيات', 'خريطة الموقع sitemap.xml', 'pass', 'موجودة.') : x.status === 404 && add('أساسيات', 'خريطة الموقع sitemap.xml', 'note', 'غير موجودة.', 'أضفها لمساعدة محركات البحث في أرشفة الموقع.'); }
  } catch { }

  // 6) ملفات الموقع الفعلية
  if (!ctx.deep) {
    const { files } = await fetchAssets([home], 10);
    inspectFiles([home], files, add);
    ctx.files = manifest([home], files);
  }

  // 7) مؤشرات سعودية من الصفحة الرئيسية (تفاصيلها في الفحص الشامل على كل الصفحات)
  const legalMissing = legalFor([home]).list.filter(l => l.level !== 'note' && !legalFind([home], l));

  const weight = { critical: 12, medium: 6, note: 2, pass: 0 };
  const score = Math.max(0, 100 - items.reduce((s, i) => s + weight[i.level], 0));
  const counts = { critical: 0, medium: 0, note: 0, pass: 0 };
  items.forEach(i => counts[i.level]++);
  const order = { critical: 0, medium: 1, note: 2, pass: 3 };
  items.sort((a, b) => order[a.level] - order[b.level]);
  return { url: main.finalUrl, host, score, counts, items, legalLocked: legalMissing.length, files: ctx.files, at: Date.now() };
});

// ================= الفحص الشامل (بعد الدفع) =================
// يبني على الأساسي، ويزحف حتى 12 صفحة داخلية، ويضيف فحوصات أمنية وتقنية أعمق والمتطلبات السعودية بالتفصيل.
// كله قراءة فقط مثل أي زائر — بدون أي محاولة اختراق.
export const fullScan = inScan(async function (input) {
  const ctx = { deep: true };
  const base = await scan(input, ctx);
  const items = base.items;
  const add = (group, title, level, detail, fix, extra) => items.push({ group, title, level, detail, fix, ...extra });

  const home = ctx.main;
  const origin = new URL(home.finalUrl).origin;
  const html = home.body || '';

  // --- زحف الصفحات الداخلية (نفضّل صفحات السياسات والتواصل) ---
  const hrefs = [...new Set((html.match(/href=["']([^"'#]+)["']/gi) || []).map(m => m.slice(6, -1)))]
    .map(l => { try { return new URL(l, home.finalUrl); } catch { return null; } })
    .filter(l => l && l.origin === origin && !/\.(png|jpe?g|gif|svg|webp|css|js|ico|pdf|zip|xml)$/i.test(l.pathname))
    .map(l => (l.hash = '', l.href));
  const prio = /privacy|policy|terms|return|refund|about|contact|faq|shipping|خصوصية|سياسة|شروط|استرجاع|استبدال|تواصل|من-نحن/i;
  const toVisit = [...new Set(hrefs)].sort((a, b) => prio.test(decodeURIComponent(b)) - prio.test(decodeURIComponent(a))).slice(0, 12);
  const pages = [ctx.home];
  await Promise.all(toVisit.filter(u => u !== home.finalUrl).map(async u => {
    try { const r = await follow(u, { timeout: 10000 }); if (!pages.some(p => p.url === r.finalUrl)) pages.push({ url: r.finalUrl, name: nameOf(r.finalUrl), type: 'html', own: true, status: r.status, size: r.size, ms: r.time, body: r.status < 400 && /html/i.test(r.headers['content-type'] || 'html') ? r.body : '', headers: r.headers }); }
    catch { pages.push({ url: u, name: nameOf(u), type: 'html', own: true, status: 0, body: '' }); }
  }));
  const allHtml = pages.map(p => p.body).join('\n');
  const path = u => nameOf(u).replace(new URL(u).host, '') || '/';

  // --- تقني على مستوى الموقع ---
  const bad = pages.filter(p => [404, 410].includes(p.status) || p.status >= 500);
  bad.length ? add('تقني متقدم', 'صفحات لا تعمل', 'critical', `${bad.length} من ${pages.length} صفحة: ${bad.slice(0, 5).map(p => path(p.url)).join('، ')}`, 'أصلح الصفحات أو أضف تحويلات 301 للعناوين الجديدة.')
    : add('تقني متقدم', 'سلامة الصفحات', 'pass', `فحصنا ${pages.length} صفحة وكلها تعمل.`);
  const titles = pages.filter(p => p.body).map(p => ({ p, t: (p.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]?.trim() || '' }));
  const noTitle = titles.filter(x => !x.t);
  if (noTitle.length) add('تقني متقدم', 'صفحات بدون عنوان', 'medium', noTitle.slice(0, 5).map(x => path(x.p.url)).join('، '), 'أضف <title> فريداً لكل صفحة.');
  const dup = Object.entries(titles.reduce((m, x) => (x.t && (m[x.t] = (m[x.t] || 0) + 1), m), {})).filter(([, n]) => n > 1);
  if (dup.length) add('تقني متقدم', 'عناوين صفحات مكررة', 'note', `${dup.length} عنوان مكرر بين الصفحات، مثل: «${dup[0][0].slice(0, 60)}»`, 'اجعل عنوان كل صفحة يصف محتواها.');
  const noDesc = pages.filter(p => p.body && !/<meta[^>]+name=["']?description\b/i.test(p.body));
  if (noDesc.length > 1) add('تقني متقدم', 'صفحات بدون وصف', 'note', `${noDesc.length} صفحة بدون meta description.`, 'أضف وصفاً مختصراً لكل صفحة مهمة.');
  const icon = /<link[^>]+rel=["']?[^"'>]*icon/i.test(html) || await request(origin + '/favicon.ico', { body: false, timeout: 6000 }).then(x => x.status !== 404, () => true);
  if (!icon) add('تقني متقدم', 'أيقونة الموقع (Favicon)', 'note', 'لا توجد أيقونة معرّفة.', 'أضف <link rel="icon"> بشعار المتجر.');
  if (!/og:title/i.test(html)) add('تقني متقدم', 'بطاقة المشاركة في الشبكات', 'note', 'لا توجد وسوم Open Graph، روابطك تظهر بدون صورة وعنوان في واتساب وتويتر.', 'أضف og:title و og:description و og:image.');

  // --- أمني متقدم ---
  if (home.finalUrl.startsWith('https:')) {
    const mixed = [...new Set((allHtml.match(/(?:src|href)=["']http:\/\/[^"']+/gi) || []).filter(m => !/^href/i.test(m) || /\.(css|js)(\?|$)/i.test(m)))];
    mixed.length ? add('أمان متقدم', 'محتوى مختلط (http داخل https)', 'medium', `${mixed.length} مورد يُحمَّل عبر http غير الآمن.`, 'غيّر روابط الصور والسكربتات إلى https.', { ev: pages.map(p => { const i = p.body.indexOf(mixed[0]); return i < 0 ? null : find({ name: p.name, body: p.body }, new RegExp(mixed[0].replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))); }).find(Boolean) })
      : add('أمان متقدم', 'المحتوى المختلط', 'pass', 'كل الموارد تُحمَّل عبر https.');
  }
  const cookies = [].concat(home.headers['set-cookie'] || []);
  const weak = cookies.filter(c => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c)).map(c => c.split('=')[0]);
  if (cookies.length) weak.length ? add('أمان متقدم', 'إعدادات ملفات تعريف الارتباط', 'medium', `ملفات ينقصها Secure أو HttpOnly أو SameSite: ${weak.slice(0, 5).join('، ')}`, 'فعّل Secure و HttpOnly و SameSite=Lax لملفات الجلسة.')
    : add('أمان متقدم', 'إعدادات ملفات تعريف الارتباط', 'pass', 'كل الملفات محمية.');
  const insecureForm = /<form[^>]+action=["']http:\/\//i.test(allHtml);
  if (insecureForm) add('أمان متقدم', 'نماذج ترسل بيانات بدون تشفير', 'critical', 'يوجد نموذج يرسل البيانات إلى رابط http.', 'غيّر action النموذج إلى https.');
  const ext = [...new Set((allHtml.match(/<script[^>]+src=["']https?:\/\/([^/"']+)/gi) || []).map(m => m.replace(/.*\/\//, '')).filter(h => !origin.includes(h)))];
  if (ext.length > 8) add('أمان متقدم', 'سكربتات خارجية كثيرة', 'note', `${ext.length} نطاق خارجي يحمّل سكربتات: ${ext.slice(0, 6).join('، ')}…`, 'راجع السكربتات غير الضرورية؛ كل سكربت خارجي يقدر يقرأ بيانات الصفحة.');
  if (!home.headers['permissions-policy']) add('أمان متقدم', 'ترويسة Permissions-Policy', 'note', 'غير موجودة.', 'حدّد صلاحيات المتصفح (الكاميرا، الموقع…) التي يحتاجها موقعك فقط.');
  if (home.headers['access-control-allow-origin'] === '*') add('أمان متقدم', 'مشاركة الموارد مفتوحة للجميع (CORS)', 'note', 'الصفحة الرئيسية ترجع Access-Control-Allow-Origin: *', 'قيّدها بالنطاقات التي تحتاجها فقط.');

  // --- الملفات الفعلية ---
  const read = pages.filter(p => p.body);
  const { files, total } = await fetchAssets(read, 30);
  inspectFiles(read, files, add);

  // --- المتطلبات القانونية والتجارية السعودية ---
  // موقع يُبنى بالجافاسكربت يصلنا شبه فارغ، فلا ندّعي أن المتطلب غير موجود
  const thin = read.reduce((n, p) => n + strip(p.body).trim().length, 0) / read.length < 250;
  const { store, list } = legalFor(read);
  if (!store) add(LG, 'متطلبات المتاجر', 'pass', 'لم نجد سلة أو صفحة دفع، فلم نطبّق متطلبات المتاجر (السجل التجاري، الاسترجاع، الشحن). إذا كنت تبيع من الموقع فهي مطلوبة منك.');
  for (const l of list) {
    const ev = legalFind(read, l);
    if (ev) add(LG, l.title, 'pass', `موجود في: ${ev.file}`, undefined, { ev, refs: l.refs });
    else if (thin) add(LG, l.title, 'note', 'تعذّر التأكد: محتوى الموقع يُبنى بالجافاسكربت داخل المتصفح ولا يظهر في الملفات التي قرأناها.', `تأكد بنفسك من وجوده. ${l.fix}`, { refs: l.refs });
    else add(LG, l.title, l.level, `لم نجده في الصفحات التي قرأناها (${read.length}). ${l.why}`, l.fix, { refs: l.refs });
  }

  // --- تحليل الذكاء الاصطناعي للملفات نفسها ---
  const review = await aiReview({ host: base.host, pages: read, assets: files, items });
  for (const c of review.corrections || []) {
    const i = items.find(x => x.group === LG && x.title === c.title && x.level !== 'pass');
    if (i) Object.assign(i, { level: 'pass', detail: `موجود في: ${c.ev.file}`, fix: undefined, ev: c.ev, ai: true });
  }
  items.push(...(review.findings || []));
  const { findings, corrections, ...ai } = review;

  const score = fullScore(items);
  const counts = { critical: 0, medium: 0, note: 0, pass: 0 };
  items.forEach(i => counts[i.level]++);
  const order = { critical: 0, medium: 1, note: 2, pass: 3 };
  items.sort((a, b) => order[a.level] - order[b.level]);
  return { ...base, full: true, score, counts, items, legalLocked: 0, pages: pages.length, files: manifest(pages, files), filesTotal: pages.length + total, ai, at: Date.now() };
});

// ملاحظات الذكاء تختلف قليلاً بين فحص وآخر، فنضع سقفاً لخصمها حتى تبقى الدرجة ثابتة وعادلة
const AI_CAP = 15;
export function fullScore(items) {
  const weight = { critical: 10, medium: 5, note: 1.5, pass: 0 };
  const sum = list => list.reduce((s, i) => s + weight[i.level], 0);
  return Math.max(0, Math.round(100 - sum(items.filter(i => !i.ai)) - Math.min(AI_CAP, sum(items.filter(i => i.ai)))));
}
