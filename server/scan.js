// الفحص الأساسي الحقيقي: يجلب الموقع من السيرفر ويفحص الأمان والأداء والأساسيات.
// يرفض العناوين الداخلية والخاصة (حماية من SSRF) عند كل اتصال، بما فيها التحويلات.
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dns from 'node:dns';
import net from 'node:net';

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

function request(url, { method = 'GET', body = true, timeout = 12000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const bare = u.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(bare) && isPrivate(bare)) return reject(new Error('BLOCKED_PRIVATE'));
    const mod = u.protocol === 'https:' ? https : http;
    const t0 = performance.now();
    const req = mod.request(u, { method, lookup: safeLookup, headers: { 'user-agent': UA, accept: 'text/html,*/*' }, timeout, rejectUnauthorized: true }, res => {
      const ttfb = performance.now() - t0;
      if (!body || method === 'HEAD') { res.resume(); return resolve({ status: res.statusCode, headers: res.headers, ttfb, time: ttfb, body: '' }); }
      let size = 0; const chunks = [];
      res.on('data', c => { size += c.length; if (size <= MAX_BODY) chunks.push(c); else res.destroy(); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, ttfb, time: performance.now() - t0, size, body: Buffer.concat(chunks).toString('utf8') }));
      res.on('close', () => resolve({ status: res.statusCode, headers: res.headers, ttfb, time: performance.now() - t0, size, body: Buffer.concat(chunks).toString('utf8') }));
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
    const r = await request(cur, opts);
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
      const s = tls.connect({ host: addr, port: 443, servername: host, timeout: 8000 }, () => {
        const c = s.getPeerCertificate(); s.end();
        resolve(c?.valid_to ? Math.floor((new Date(c.valid_to) - Date.now()) / 86400000) : null);
      });
      s.on('error', () => resolve(null)); s.on('timeout', () => { s.destroy(); resolve(null); });
    });
  });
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

export async function scan(input) {
  const u = normalizeUrl(input);
  const host = u.hostname;
  const items = [];
  const add = (group, title, level, detail, fix) => items.push({ group, title, level, detail, fix });

  // 1) الاتصال الآمن
  let main, httpsOk = true;
  try { main = await follow(`https://${host}${u.pathname}`, {}); }
  catch (e) {
    if (e.message === 'BLOCKED_PRIVATE') throw e;
    httpsOk = false;
    try { main = await follow(`http://${host}${u.pathname}`, {}); }
    catch (e2) { throw new Error(e2.message === 'BLOCKED_PRIVATE' ? 'BLOCKED_PRIVATE' : 'UNREACHABLE'); }
  }
  if (httpsOk) add('أمان', 'الاتصال الآمن HTTPS', 'pass', 'الموقع يعمل عبر https.');
  else add('أمان', 'الاتصال الآمن HTTPS', 'critical', 'الموقع لا يعمل عبر https أو شهادته غير صالحة.', 'فعّل شهادة SSL من الاستضافة (Let’s Encrypt مجانية).');

  try {
    const r = await request(`http://${host}/`, { body: false });
    const loc = r.headers.location || '';
    if (r.status >= 300 && r.status < 400 && loc.startsWith('https://')) add('أمان', 'التحويل من http إلى https', 'pass', 'الزائر يُحوَّل تلقائياً للاتصال الآمن.');
    else add('أمان', 'التحويل من http إلى https', 'medium', 'فتح الموقع بـ http لا يحوّل الزائر إلى https.', 'أضف تحويل 301 من http إلى https في إعدادات الاستضافة.');
  } catch { /* http مغلق تماماً = مقبول */ }

  if (httpsOk) {
    const days = await certDays(host);
    if (days == null) add('أمان', 'صلاحية شهادة SSL', 'note', 'تعذّر قراءة تاريخ انتهاء الشهادة.');
    else if (days < 14) add('أمان', 'صلاحية شهادة SSL', 'critical', `الشهادة تنتهي خلال ${days} يوم.`, 'جدّد الشهادة أو فعّل التجديد التلقائي.');
    else if (days < 30) add('أمان', 'صلاحية شهادة SSL', 'medium', `الشهادة تنتهي خلال ${days} يوم.`, 'تأكد من تفعيل التجديد التلقائي.');
    else add('أمان', 'صلاحية شهادة SSL', 'pass', `الشهادة صالحة لـ ${days} يوم.`);
  }

  // 2) ترويسات الأمان
  const h = main.headers;
  const hdr = (name, title, level, fix) => h[name] ? add('أمان', title, 'pass', 'مفعّلة.') : add('أمان', title, level, 'غير موجودة في استجابة الموقع.', fix);
  hdr('strict-transport-security', 'ترويسة HSTS', 'medium', 'أضف Strict-Transport-Security: max-age=31536000; includeSubDomains');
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
  const title = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]?.trim();
  title ? add('أساسيات', 'عنوان الصفحة', 'pass', title.slice(0, 80)) : add('أساسيات', 'عنوان الصفحة', 'medium', 'لا يوجد وسم <title>.', 'أضف عنواناً واضحاً يظهر في نتائج البحث.');
  /<meta[^>]+name=["']description["']/i.test(html) ? add('أساسيات', 'وصف الصفحة لمحركات البحث', 'pass', 'موجود.')
    : add('أساسيات', 'وصف الصفحة لمحركات البحث', 'note', 'لا يوجد meta description.', 'أضف وصفاً مختصراً (150 حرفاً تقريباً).');
  /<meta[^>]+name=["']viewport["']/i.test(html) ? add('أساسيات', 'التوافق مع الجوال', 'pass', 'وسم viewport موجود.')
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
  await Promise.all(links.map(async l => { try { const r = await request(l, { body: false, timeout: 8000 }); if (r.status >= 400) broken.push(`${new URL(l).pathname} (${r.status})`); } catch { broken.push(new URL(l).pathname); } }));
  if (!links.length) add('أساسيات', 'الروابط الداخلية', 'note', 'لم نجد روابط داخلية لفحصها في الصفحة الرئيسية.');
  else if (broken.length) add('أساسيات', 'روابط مكسورة', broken.length > 2 ? 'critical' : 'medium', `${broken.length} من ${links.length} رابط فُحص لا يعمل: ${broken.slice(0, 5).join('، ')}`, 'صحّح الروابط أو أضف تحويلات للصفحات المحذوفة.');
  else add('أساسيات', 'الروابط الداخلية', 'pass', `فحصنا ${links.length} رابط وكلها تعمل.`);

  for (const [p, t] of [['/robots.txt', 'ملف robots.txt'], ['/sitemap.xml', 'خريطة الموقع sitemap.xml']]) {
    try { const r = await request(origin + p, { body: false, timeout: 6000 }); r.status < 400 ? add('أساسيات', t, 'pass', 'موجود.') : add('أساسيات', t, 'note', 'غير موجود.', 'أضفه لمساعدة محركات البحث في أرشفة الموقع.'); } catch { }
  }

  // 6) مؤشرات قانونية سعودية (تُحسب الآن وتُعرض تفاصيلها في الفحص الشامل)
  const text = strip(html);
  const legal = [
    [/سياسة الخصوصية|privacy/i, 'سياسة الخصوصية'],
    [/استرجاع|استبدال|refund|return/i, 'سياسة الاسترجاع والاستبدال'],
    [/السجل التجاري|سجل تجاري|س\.ت|commercial registration|\bC\.?R\.? ?(?:No|Number)/i, 'رقم السجل التجاري'],
    [/الرقم الضريبي|ضريبة القيمة المضافة|\bVAT\b/i, 'الرقم الضريبي'],
    [/الشروط والأحكام|terms/i, 'الشروط والأحكام'],
    [/توثيق|المركز السعودي للأعمال|maroof|معروف/i, 'توثيق المتجر']
  ];
  const legalMissing = legal.filter(([re]) => !re.test(text) && !re.test(html)).map(([, t]) => t);

  const weight = { critical: 12, medium: 6, note: 2, pass: 0 };
  const score = Math.max(0, 100 - items.reduce((s, i) => s + weight[i.level], 0));
  const counts = { critical: 0, medium: 0, note: 0, pass: 0 };
  items.forEach(i => counts[i.level]++);
  const order = { critical: 0, medium: 1, note: 2, pass: 3 };
  items.sort((a, b) => order[a.level] - order[b.level]);
  return { url: main.finalUrl, host, score, counts, items, legalLocked: legalMissing.length, at: Date.now() };
}

// ================= الفحص الشامل (بعد الدفع) =================
// يبني على الأساسي، ويزحف حتى 12 صفحة داخلية، ويضيف فحوصات أمنية وتقنية أعمق والمتطلبات السعودية بالتفصيل.
// كله قراءة فقط مثل أي زائر — بدون أي محاولة اختراق.
export async function fullScan(input) {
  const base = await scan(input);
  const items = base.items.filter(i => !i.legalTeaser);
  const add = (group, title, level, detail, fix) => items.push({ group, title, level, detail, fix });

  const home = await follow(base.url, {});
  const origin = new URL(home.finalUrl).origin;
  const html = home.body || '';

  // --- زحف الصفحات الداخلية (نفضّل صفحات السياسات والتواصل) ---
  const hrefs = [...new Set((html.match(/href=["']([^"'#]+)["']/gi) || []).map(m => m.slice(6, -1)))]
    .map(l => { try { return new URL(l, home.finalUrl); } catch { return null; } })
    .filter(l => l && l.origin === origin && !/\.(png|jpe?g|gif|svg|webp|css|js|ico|pdf|zip|xml)$/i.test(l.pathname))
    .map(l => (l.hash = '', l.href));
  const prio = /privacy|policy|terms|return|refund|about|contact|faq|shipping|خصوصية|سياسة|شروط|استرجاع|استبدال|تواصل|من-نحن/i;
  const toVisit = [...new Set(hrefs)].sort((a, b) => prio.test(decodeURIComponent(b)) - prio.test(decodeURIComponent(a))).slice(0, 12);
  const pages = [{ url: home.finalUrl, status: home.status, body: html }];
  await Promise.all(toVisit.filter(u => u !== home.finalUrl).map(async u => {
    try { const r = await follow(u, { timeout: 10000 }); pages.push({ url: u, status: r.status, body: r.body || '' }); }
    catch { pages.push({ url: u, status: 0, body: '' }); }
  }));
  const allHtml = pages.map(p => p.body).join('\n');
  const allText = pages.map(p => strip(p.body)).join(' ');
  const path = u => decodeURIComponent(new URL(u).pathname) || '/';

  // --- تقني على مستوى الموقع ---
  const bad = pages.filter(p => !p.status || p.status >= 400);
  bad.length ? add('تقني متقدم', 'صفحات لا تعمل', 'critical', `${bad.length} من ${pages.length} صفحة: ${bad.slice(0, 5).map(p => path(p.url)).join('، ')}`, 'أصلح الصفحات أو أضف تحويلات 301 للعناوين الجديدة.')
    : add('تقني متقدم', 'سلامة الصفحات', 'pass', `فحصنا ${pages.length} صفحة وكلها تعمل.`);
  const titles = pages.filter(p => p.body).map(p => ({ p, t: (p.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]?.trim() || '' }));
  const noTitle = titles.filter(x => !x.t);
  if (noTitle.length) add('تقني متقدم', 'صفحات بدون عنوان', 'medium', noTitle.slice(0, 5).map(x => path(x.p.url)).join('، '), 'أضف <title> فريداً لكل صفحة.');
  const dup = Object.entries(titles.reduce((m, x) => (x.t && (m[x.t] = (m[x.t] || 0) + 1), m), {})).filter(([, n]) => n > 1);
  if (dup.length) add('تقني متقدم', 'عناوين صفحات مكررة', 'note', `${dup.length} عنوان مكرر بين الصفحات، مثل: «${dup[0][0].slice(0, 60)}»`, 'اجعل عنوان كل صفحة يصف محتواها.');
  const noDesc = pages.filter(p => p.body && !/<meta[^>]+name=["']description["']/i.test(p.body));
  if (noDesc.length > 1) add('تقني متقدم', 'صفحات بدون وصف', 'note', `${noDesc.length} صفحة بدون meta description.`, 'أضف وصفاً مختصراً لكل صفحة مهمة.');
  if (!/<link[^>]+rel=["'](?:shortcut )?icon/i.test(html)) add('تقني متقدم', 'أيقونة الموقع (Favicon)', 'note', 'لا توجد أيقونة معرّفة.', 'أضف <link rel="icon"> بشعار المتجر.');
  if (!/og:title/i.test(html)) add('تقني متقدم', 'بطاقة المشاركة في الشبكات', 'note', 'لا توجد وسوم Open Graph، روابطك تظهر بدون صورة وعنوان في واتساب وتويتر.', 'أضف og:title و og:description و og:image.');

  // --- أمني متقدم ---
  if (home.finalUrl.startsWith('https:')) {
    const mixed = [...new Set((allHtml.match(/(?:src|href)=["']http:\/\/[^"']+/gi) || []).filter(m => !/^href/i.test(m) || /\.(css|js)(\?|$)/i.test(m)))];
    mixed.length ? add('أمان متقدم', 'محتوى مختلط (http داخل https)', 'medium', `${mixed.length} مورد يُحمَّل عبر http غير الآمن.`, 'غيّر روابط الصور والسكربتات إلى https.')
      : add('أمان متقدم', 'المحتوى المختلط', 'pass', 'كل الموارد تُحمَّل عبر https.');
  }
  const cookies = [].concat(home.headers['set-cookie'] || []);
  const weak = cookies.filter(c => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c)).map(c => c.split('=')[0]);
  if (cookies.length) weak.length ? add('أمان متقدم', 'إعدادات ملفات تعريف الارتباط', 'medium', `ملفات ينقصها Secure أو HttpOnly أو SameSite: ${weak.slice(0, 5).join('، ')}`, 'فعّل Secure و HttpOnly و SameSite=Lax لملفات الجلسة.')
    : add('أمان متقدم', 'إعدادات ملفات تعريف الارتباط', 'pass', 'كل الملفات محمية.');
  const insecureForm = /<form[^>]+action=["']http:\/\//i.test(allHtml);
  if (insecureForm) add('أمان متقدم', 'نماذج ترسل بيانات بدون تشفير', 'critical', 'يوجد نموذج يرسل البيانات إلى رابط http.', 'غيّر action النموذج إلى https.');
  const jq = allHtml.match(/jquery[.-]?(\d+)\.(\d+)\.(\d+)(?:\.min)?\.js/i);
  if (jq && (+jq[1] < 3 || (+jq[1] === 3 && +jq[2] < 5))) add('أمان متقدم', 'مكتبة jQuery قديمة', 'medium', `الإصدار ${jq[1]}.${jq[2]}.${jq[3]} فيه ثغرات معروفة.`, 'حدّث jQuery إلى 3.5 أو أحدث.');
  const ext = [...new Set((allHtml.match(/<script[^>]+src=["']https?:\/\/([^/"']+)/gi) || []).map(m => m.replace(/.*\/\//, '')).filter(h => !origin.includes(h)))];
  if (ext.length > 8) add('أمان متقدم', 'سكربتات خارجية كثيرة', 'note', `${ext.length} نطاق خارجي يحمّل سكربتات: ${ext.slice(0, 6).join('، ')}…`, 'راجع السكربتات غير الضرورية؛ كل سكربت خارجي يقدر يقرأ بيانات الصفحة.');
  if (!home.headers['permissions-policy']) add('أمان متقدم', 'ترويسة Permissions-Policy', 'note', 'غير موجودة.', 'حدّد صلاحيات المتصفح (الكاميرا، الموقع…) التي يحتاجها موقعك فقط.');
  if (home.headers['access-control-allow-origin'] === '*') add('أمان متقدم', 'مشاركة الموارد مفتوحة للجميع (CORS)', 'note', 'الصفحة الرئيسية ترجع Access-Control-Allow-Origin: *', 'قيّدها بالنطاقات التي تحتاجها فقط.');

  // --- المتطلبات القانونية والتجارية السعودية ---
  const texts = pages.map(x => ({ url: x.url, t: strip(x.body) }));
  const where = re => { const p = texts.find(x => re.test(x.t)); return p ? path(p.url) : null; };
  const legal = [
    [/السجل التجاري|سجل تجاري|س\.ت|رقم السجل|commercial registration|\bC\.?R\.? ?(?:No|Number)/i, 'رقم السجل التجاري', 'critical',
      'يلزم المتجر الإلكتروني إظهار بيانات التاجر، ومنها رقم السجل التجاري، بشكل واضح.', 'أضف رقم السجل التجاري في تذييل كل الصفحات.'],
    [/توثيق|المركز السعودي للأعمال|business\.sa|maroof|معروف/i, 'التوثيق في المركز السعودي للأعمال', 'medium',
      'شعار أو رابط التوثيق يرفع ثقة العميل ويؤكد هوية التاجر.', 'وثّق متجرك وأضف شعار التوثيق ورابطه في التذييل.'],
    [/سياسة الخصوصية|الخصوصية|privacy/i, 'سياسة الخصوصية', 'critical',
      'نظام حماية البيانات الشخصية يتطلب إبلاغ المستخدم بالبيانات التي تُجمع وسبب جمعها ومدة حفظها.', 'انشر صفحة سياسة خصوصية واضحة واربطها من التذييل ومن نماذج التسجيل.'],
    [/استرجاع|استبدال|إرجاع|refund|return/i, 'سياسة الاسترجاع والاستبدال', 'critical',
      'يلزم توضيح شروط الإرجاع والاستبدال ومددها للمستهلك قبل الشراء.', 'أضف صفحة سياسة الاسترجاع والاستبدال واربطها من صفحة الدفع والتذييل.'],
    [/الشروط والأحكام|شروط الاستخدام|terms/i, 'الشروط والأحكام', 'medium',
      'توضّح العلاقة بينك وبين العميل وتحميك عند الخلاف.', 'أضف صفحة الشروط والأحكام.'],
    [/الرقم الضريبي|ضريبة القيمة المضافة|رقم ضريبي|\bVAT\b/i, 'الرقم الضريبي وإيضاح الضريبة', 'medium',
      'إذا كنت مسجلاً في ضريبة القيمة المضافة يلزم إظهار رقمك الضريبي وتوضيح أن الأسعار شاملة الضريبة.', 'أضف الرقم الضريبي في التذييل وعبارة «الأسعار شاملة الضريبة».'],
    [/(?:\+?966|00966|\b05)\d{8}|\b9200\d{5}\b|mailto:|واتساب|whatsapp|اتصل بنا|تواصل معنا/i, 'وسائل التواصل', 'medium',
      'يجب أن يجد العميل وسيلة واضحة للتواصل مع المتجر.', 'أضف رقم جوال أو بريد أو واتساب في صفحة تواصل معنا والتذييل.'],
    [/الشحن|التوصيل|shipping|delivery/i, 'سياسة الشحن والتوصيل', 'note',
      'توضيح مدة وتكلفة الشحن يقلل الشكاوى والطلبات الملغاة.', 'أضف صفحة الشحن والتوصيل بالمدد والأسعار.'],
    [/ر\.س|ريال|\bSAR\b|﷼/, 'الأسعار بالريال السعودي', 'note',
      'عرض الأسعار بالريال يوضح للعميل التكلفة النهائية.', 'اعرض الأسعار بالريال السعودي.']
  ];
  for (const [re, title, level, why, fix] of legal) {
    const at = where(re);
    at ? add('المتطلبات السعودية', title, 'pass', `موجود في: ${at}`) : add('المتطلبات السعودية', title, level, `لم نجده في ${pages.length} صفحة فحصناها. ${why}`, fix);
  }

  const weight = { critical: 10, medium: 5, note: 1.5, pass: 0 };
  const score = Math.max(0, Math.round(100 - items.reduce((s, i) => s + weight[i.level], 0)));
  const counts = { critical: 0, medium: 0, note: 0, pass: 0 };
  items.forEach(i => counts[i.level]++);
  const order = { critical: 0, medium: 1, note: 2, pass: 3 };
  items.sort((a, b) => order[a.level] - order[b.level]);
  return { ...base, full: true, score, counts, items, legalLocked: 0, pages: pages.length, at: Date.now() };
}
