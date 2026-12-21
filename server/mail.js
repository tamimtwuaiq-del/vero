import nodemailer from 'nodemailer';

const { SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS, MAIL_FROM, BREVO_API_KEY, MAIL_FROM_EMAIL, MAIL_FROM_NAME } = process.env;
// Brevo يرسل عبر HTTPS (منفذ 443) — يعمل على خطة Render المجانية التي تحجب منافذ SMTP
const brevoReady = Boolean(BREVO_API_KEY && MAIL_FROM_EMAIL);
export const mailReady = brevoReady || Boolean(SMTP_HOST && SMTP_USER && SMTP_PASS);
export const APP_URL = (process.env.APP_URL || process.env.RENDER_EXTERNAL_URL || `http://localhost:${process.env.PORT || 3000}`).replace(/\/$/, '');

const transport = mailReady && !brevoReady
  ? nodemailer.createTransport({
      host: SMTP_HOST,
      port: Number(SMTP_PORT || 465),
      secure: String(SMTP_SECURE ?? 'true') === 'true',
      auth: { user: SMTP_USER, pass: SMTP_PASS }
    })
  : null;

async function brevoSend(to, subject, html, text) {
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      sender: { email: MAIL_FROM_EMAIL, name: MAIL_FROM_NAME || 'VERO' },
      to: [{ email: to }], subject, htmlContent: html, textContent: text
    })
  });
  if (!r.ok) {
    const msg = await r.text().catch(() => '');
    console.error('[mail] Brevo error', r.status, msg.slice(0, 300));
    throw new Error('MAIL_SEND_FAILED');
  }
  return r.json();
}

export async function verifyMail() {
  if (brevoReady) {
    try {
      const r = await fetch('https://api.brevo.com/v3/account', { headers: { 'api-key': BREVO_API_KEY, accept: 'application/json' } });
      if (!r.ok) console.error('[mail] Brevo key check failed:', r.status);
      return r.ok;
    } catch (e) { console.error('[mail] Brevo unreachable:', e.message); return false; }
  }
  if (!transport) return false;
  try { await transport.verify(); return true; }
  catch (e) { console.error('[mail] SMTP verify failed:', e.message); return false; }
}

export async function send(to, subject, html, text) {
  if (brevoReady) return brevoSend(to, subject, html, text);
  if (!transport) {
    console.log(`\n[mail:dev] SMTP غير مُعد — الرسالة لم تُرسل فعلياً\n  إلى: ${to}\n  الموضوع: ${subject}\n  ${text}\n`);
    return { dev: true };
  }
  return transport.sendMail({ from: MAIL_FROM || SMTP_USER, to, subject, html, text });
}

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// قالب موحد لكل الإيميلات (يعمل في Gmail و Outlook: جداول + ستايل داخلي)
export function layout({ title, body, footer = '' }) {
  return `<!doctype html><html lang="ar" dir="rtl"><body style="margin:0;background:#050607;padding:32px 12px;font-family:Tahoma,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;background:#0C0F11;border:1px solid #1C2226;border-radius:18px">
<tr><td style="padding:28px 32px;border-bottom:1px solid #1C2226;direction:ltr;text-align:left">
<span style="font:800 26px Arial,sans-serif;letter-spacing:4px;color:#F2F5F3"><span style="color:#00E2A5">&#10003;</span>ERO</span></td></tr>
<tr><td style="padding:32px;color:#F2F5F3;direction:rtl;text-align:right">
<h1 style="margin:0 0 16px;font-size:24px;line-height:1.6;color:#F2F5F3">${esc(title)}</h1>
${body}
</td></tr>
<tr><td style="padding:20px 32px;border-top:1px solid #1C2226;color:#7D8984;font-size:12px;line-height:1.8;direction:rtl;text-align:right">
VERO — فحص المواقع قبل الإطلاق · المملكة العربية السعودية<br>${footer}
</td></tr></table></td></tr></table></body></html>`;
}

export function otpEmail(name, code, purpose) {
  const what = { verify: 'لتأكيد بريدك وإكمال إنشاء الحساب', login: 'لتسجيل الدخول إلى حسابك', reset: 'لإعادة تعيين كلمة المرور' }[purpose];
  const subject = `رمز التحقق من VERO: ${code}`;
  const html = layout({
    title: `أهلاً ${name}`,
    body: `<p style="margin:0 0 20px;font-size:16px;line-height:1.9;color:#C9D1CD">استخدم هذا الرمز ${what}:</p>
<div style="direction:ltr;text-align:center;margin:0 0 20px"><span style="display:inline-block;font:700 38px 'Courier New',monospace;letter-spacing:12px;color:#00E2A5;background:#050607;border:1px solid #1C2226;border-radius:14px;padding:16px 26px">${code}</span></div>
<p style="margin:0;font-size:14px;line-height:1.9;color:#9AA5A0">الرمز صالح لمدة 10 دقائق. لا تشاركه مع أحد — فريق VERO لن يطلبه منك أبداً.<br>إذا لم تطلب هذا الرمز، تجاهل الرسالة.</p>`,
    footer: 'رسالة تلقائية، لا ترد عليها.'
  });
  return { subject, html, text: `رمز التحقق من VERO: ${code} — صالح لمدة 10 دقائق.` };
}
