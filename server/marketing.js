// الإيميلات الإعلانية: تُرسل لكل مستخدم مؤكَّد وافق على الاستلام، كل MARKETING_INTERVAL_HOURS (افتراضياً 48 ساعة)
// كل رسالة فيها رابط إلغاء اشتراك بضغطة واحدة.
import { db } from './db.js';
import { send, layout, APP_URL } from './mail.js';

const HOURS = Number(process.env.MARKETING_INTERVAL_HOURS || 48);
const INTERVAL = HOURS * 3600 * 1000;

const CAMPAIGNS = [
  { subject: 'قبل ما تطلق موقعك: 3 أشياء يغفل عنها أغلب أصحاب المتاجر', title: '3 أشياء يغفل عنها أغلب أصحاب المتاجر',
    points: ['إظهار رقم السجل التجاري ورابط التوثيق في تذييل الموقع.', 'سياسة استرجاع واضحة ومكتوبة قبل أول طلب.', 'شهادة SSL مفعّلة وتحويل كل الصفحات إلى https.'] },
  { subject: 'موقعك بطيء على الجوال؟ هذا يكلّفك عملاء', title: 'كل ثانية تأخير تخسّرك زواراً',
    points: ['ضغط الصور وتحويلها إلى WebP.', 'تقليل السكربتات الخارجية غير الضرورية.', 'افحص سرعة صفحتك الرئيسية مجاناً من لوحة VERO.'] },
  { subject: 'ترويسات الأمان: حماية مجانية أغلب المواقع ما تفعّلها', title: 'حماية مجانية في دقائق',
    points: ['HSTS يجبر المتصفح على الاتصال الآمن دائماً.', 'X-Frame-Options يمنع تضمين موقعك في صفحات مخادعة.', 'Content-Security-Policy يقلل أثر هجمات حقن السكربتات.'] },
  { subject: 'الفحص الشامل من VERO: الأمان + المتطلبات السعودية في تقرير واحد', title: 'اعرف كل شيء قبل الإطلاق',
    points: ['فحص أمني وتقني أوسع.', 'مراجعة المتطلبات القانونية والتجارية السعودية.', 'مساعد ذكي يشرح كل ملاحظة وطريقة إصلاحها.'] }
];

function render(user) {
  const c = CAMPAIGNS[user.marketing_count % CAMPAIGNS.length];
  const unsub = `${APP_URL}/unsubscribe?t=${user.unsub_token}`;
  const list = c.points.map(p => `<li style="margin:0 0 10px">${p}</li>`).join('');
  const html = layout({
    title: c.title,
    body: `<p style="margin:0 0 14px;font-size:16px;line-height:1.9;color:#C9D1CD">أهلاً ${user.name.replace(/[<>&"']/g, '')}،</p>
<ul style="margin:0 0 22px;padding:0 20px 0 0;font-size:15px;line-height:1.9;color:#C9D1CD">${list}</ul>
<a href="${APP_URL}/#dashboard" style="display:inline-block;background:#00E2A5;color:#03140D;font-weight:700;font-size:15px;text-decoration:none;border-radius:999px;padding:13px 26px">افحص موقعك الآن</a>`,
    footer: `وصلتك هذه الرسالة لأنك وافقت على استلام النصائح والعروض من VERO. <a href="${unsub}" style="color:#9AA5A0">إلغاء الاشتراك</a>`
  });
  const text = `${c.title}\n- ${c.points.join('\n- ')}\n\nافحص موقعك: ${APP_URL}\nإلغاء الاشتراك: ${unsub}`;
  return { subject: c.subject, html, text, unsub };
}

export async function runMarketing(force = false) {
  const now = Date.now();
  const due = db.prepare(`SELECT * FROM users WHERE verified = 1 AND marketing = 1
    AND COALESCE(last_marketing_at, created_at) <= ?`).all(force ? now : now - INTERVAL);
  for (const u of due) {
    const m = render(u);
    try {
      await send(u.email, m.subject, m.html, m.text);
      db.prepare('UPDATE users SET last_marketing_at = ?, marketing_count = marketing_count + 1 WHERE id = ?').run(Date.now(), u.id);
      console.log(`[marketing] أُرسلت "${m.subject}" إلى ${u.email}`);
    } catch (e) { console.error(`[marketing] فشل الإرسال إلى ${u.email}:`, e.message); }
  }
  return due.length;
}

export function startMarketing() {
  const tick = () => runMarketing().catch(e => console.error('[marketing]', e));
  setInterval(tick, Math.min(INTERVAL, 30 * 60 * 1000)); // يفحص كل 30 دقيقة من المستحق
  setTimeout(tick, 10_000);
  console.log(`[marketing] مفعّل: رسالة كل ${HOURS} ساعة للمشتركين`);
}

if (process.argv.includes('--now')) {
  const n = await runMarketing(true);
  console.log(`[marketing] تمت المعالجة: ${n} مستخدم`);
}
