// سحب ملفات الموقع الحقيقية (HTML / JS / CSS) كما يحمّلها أي متصفح، وفحص محتواها.
// كل ملاحظة تحمل دليلاً: الملف ورقم السطر والمقتطف. قراءة فقط، ولا نجرّب مسارات غير معلنة.
import { request } from './scan.js';

export const nameOf = u => { try { const x = new URL(u); let p = x.pathname; try { p = decodeURIComponent(p); } catch { } return x.host + p; } catch { return u; } };

export function evidence(file, index, len = 0) {
  const b = file.body, line = b.slice(0, index).split('\n').length;
  const from = Math.max(b.lastIndexOf('\n', index - 1) + 1, index - 60);
  const nl = b.indexOf('\n', index + len);
  const to = Math.min(nl < 0 ? b.length : nl, index + len + 100);
  return { file: file.name, line, quote: b.slice(from, to).trim().slice(0, 300) };
}
export function find(file, re) { const m = file.body.match(re); return m ? evidence(file, m.index, m[0].length) : null; }

const attr = (tag, name) => (tag.match(new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i')) || []).slice(1).find(v => v != null);

export function assetUrls(html, base) {
  const out = [];
  for (const m of html.matchAll(/<(script|link)\b[^>]*>/gi)) {
    const script = m[1].toLowerCase() === 'script';
    if (!script && !/\bstylesheet\b/i.test(attr(m[0], 'rel') || '')) continue;
    const src = attr(m[0], script ? 'src' : 'href');
    if (!src) continue;
    try { const u = new URL(src.replace(/&amp;/g, '&'), base); if (/^https?:$/.test(u.protocol)) out.push({ url: u.href, type: script ? 'js' : 'css' }); } catch { }
  }
  return [...new Map(out.map(a => [a.url, a])).values()];
}

export async function fetchAssets(pages, limit) {
  const all = new Map();
  for (const p of pages) for (const a of assetUrls(p.body, p.url)) all.set(a.url, all.get(a.url) || a);
  const host = new URL(pages[0].url).host;
  // ملفات الموقع نفسه أولاً ثم الخارجية
  const list = [...all.values()].sort((a, b) => (new URL(b.url).host === host) - (new URL(a.url).host === host));
  const picked = list.slice(0, limit), files = [];
  let next = 0;
  await Promise.all(Array.from({ length: 6 }, async () => {
    while (next < picked.length) {
      const a = picked[next++];
      const f = { ...a, name: nameOf(a.url), own: new URL(a.url).host === host, status: 0, size: 0, body: '', ms: 0 };
      try {
        let r = await request(a.url, { timeout: 10000 });
        for (let i = 0; i < 3 && r.status >= 300 && r.status < 400 && r.headers.location; i++) r = await request(new URL(r.headers.location, a.url).href, { timeout: 10000 });
        Object.assign(f, { status: r.status, size: r.size, raw: Buffer.byteLength(r.body), body: r.status < 300 ? r.body : '', ms: Math.round(r.time), headers: r.headers, truncated: r.truncated });
      } catch (e) { f.error = e.message; }
      files.push(f);
    }
  }));
  return { files, total: list.length };
}

const mask = s => s.slice(0, 7) + '••••••' + s.slice(-2);
const SECRETS = [
  [/\bAKIA[0-9A-Z]{16}\b/, 'مفتاح AWS'],
  [/\bsk_live_[0-9A-Za-z]{20,}/, 'مفتاح دفع سري (sk_live)'],
  [/\bsk-ant-[0-9A-Za-z_-]{20,}/, 'مفتاح Anthropic'],
  [/\bsk-proj-[0-9A-Za-z_-]{20,}/, 'مفتاح OpenAI'],
  [/\bgh[pousr]_[0-9A-Za-z]{36}\b/, 'رمز GitHub'],
  [/\bxox[bp]-[0-9A-Za-z-]{20,}/, 'رمز Slack'],
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s*[A-Za-z0-9+/=]{20}/, 'مفتاح خاص']
];
// يخفي أي مفتاح قبل حفظ النص في التقرير أو إرساله للتحليل
export const redact = s => SECRETS.reduce((t, [re]) => t.replace(new RegExp(re.source, 'g'), mask), s);

const LIBS = [
  [/jQuery (?:JavaScript Library )?v(\d+)\.(\d+)\.(\d+)/, 'jQuery', [3, 5, 0], 'ثغرات XSS معروفة (CVE-2020-11022 و CVE-2020-11023)'],
  [/[*!]\s*Bootstrap v([1-3])\.(\d+)\.(\d+)/, 'Bootstrap', [3, 4, 1], 'ثغرة XSS معروفة (CVE-2019-8331)']
];
const older = (v, min) => { for (let i = 0; i < 3; i++) if (v[i] !== min[i]) return v[i] < min[i]; return false; };
const kb = n => n > 1048576 ? (n / 1048576).toFixed(1) + ' ميجابايت' : Math.round(n / 1024) + ' كيلوبايت';

// pages و assets كلها {name,url,type,body,...}
export function inspectFiles(pages, assets, add) {
  const G = 'فحص الملفات';
  // الحماية (403/429) ليست عطلاً، لذلك نعتبر 404 و410 و5xx فقط ملفات مكسورة
  const dead = assets.filter(f => [404, 410].includes(f.status) || f.status >= 500);
  const okFiles = assets.filter(f => f.body);
  if (dead.length) add(G, 'ملفات ناقصة يطلبها الموقع', 'medium', `${dead.length} ملف لا يعمل: ${dead.slice(0, 4).map(f => `${f.name} (${f.status})`).join('، ')}`, 'أعد رفع الملفات أو احذف استدعاءها من الصفحة.');
  else if (okFiles.length) add(G, 'ملفات الموقع', 'pass', `نزّلنا وقرأنا ${okFiles.length} ملف JS وCSS وكلها موجودة.`);

  let leaked = false;
  for (const f of [...pages, ...okFiles]) for (const [re, label] of SECRETS) {
    const e = find(f, re);
    if (e) { leaked = true; add(G, `${label} مكشوف للعامة`, 'critical', 'أي زائر يستطيع قراءة المفتاح من ملفات الموقع واستخدامه.', 'ألغِ المفتاح فوراً من لوحة المزوّد، وأنشئ بديلاً يُحفظ في السيرفر فقط.', { ev: { ...e, quote: redact(e.quote) } }); }
  }
  if (!leaked && okFiles.length) add(G, 'مفاتيح سرية مكشوفة', 'pass', `لم نجد مفاتيح معروفة الشكل في ${pages.length + okFiles.length} ملف.`);

  for (const [re, lib, min, why] of LIBS) for (const f of okFiles) {
    const m = f.body.match(re); if (!m) continue;
    const v = m.slice(1, 4).map(Number);
    if (older(v, min)) { add(G, `مكتبة ${lib} قديمة`, 'medium', `الإصدار ${v.join('.')} فيه ${why}.`, `حدّث ${lib} إلى آخر إصدار.`, { ev: evidence(f, m.index, m[0].length) }); break; }
  }

  const big = okFiles.filter(f => f.size > 300 * 1024).sort((a, b) => b.size - a.size);
  if (big.length) add(G, 'ملفات ثقيلة', 'note', big.slice(0, 4).map(f => `${f.name} (${kb(f.size)})`).join('، '), 'قسّم الملف أو احذف المكتبات غير المستخدمة أو أجّل تحميلها.');
  const plain = okFiles.filter(f => f.own && f.size > 20 * 1024 && !/gzip|br|zstd|deflate/.test(f.headers['content-encoding'] || ''));
  if (plain.length) add(G, 'ملفات بدون ضغط', 'note', plain.slice(0, 4).map(f => `${f.name} (${kb(f.size)})`).join('، '), 'فعّل ضغط Brotli أو gzip لملفات JS وCSS.');
  const nocache = okFiles.filter(f => f.own && !f.headers['cache-control'] && !f.headers.expires);
  if (nocache.length) add(G, 'ملفات بدون تخزين مؤقت', 'note', `${nocache.length} ملف بدون Cache-Control، مثل ${nocache[0].name}`, 'أضف Cache-Control طويل المدة للملفات الثابتة.');

  // بقايا التطوير
  for (const [re, title, level, detail, fix] of [
    [/lorem ipsum/i, 'نص تجريبي منسي', 'medium', 'يوجد نص Lorem Ipsum ظاهر في صفحة منشورة.', 'استبدله بالمحتوى الحقيقي.'],
    [/(?:src|href|action)=["']https?:\/\/(?:localhost|127\.0\.0\.1)[^"']*/i, 'رابط لجهاز المطوّر', 'critical', 'الصفحة تشير إلى localhost، وهذا لا يعمل عند الزوار.', 'غيّره إلى رابط الموقع الحقيقي.'],
    [/<meta[^>]+name=["']robots["'][^>]*noindex[^>]*>/i, 'الصفحة ممنوعة من الظهور في قوقل', 'medium', 'وسم noindex يمنع محركات البحث من أرشفة الصفحة.', 'احذف الوسم إذا كانت الصفحة للعامة.']
  ]) for (const p of pages) { const e = find(p, re); if (e) { add(G, title, level, detail, fix, { ev: e }); break; } }
}

export const manifest = (pages, assets) => [...pages.map(p => ({ ...p, type: 'html' })), ...assets]
  .map(f => ({ name: f.name, type: f.type, status: f.status, size: f.size || 0, ms: Math.round(f.ms || 0), ai: f.ai }));
