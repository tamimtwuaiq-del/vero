// ربط Moyasar: إنشاء الطلب، التحقق من الدفع من خوادم Moyasar مباشرة (لا نثق بالتحويل أو بجسم الـ webhook)،
// ثم تشغيل الفحص الشامل وإرسال إيصال الدفع.
import crypto from 'node:crypto';
import { db } from './db.js';
import { send, layout, APP_URL } from './mail.js';
import { fullScan } from './scan.js';

const PK = process.env.MOYASAR_PUBLISHABLE_KEY || '';
const SK = process.env.MOYASAR_SECRET_KEY || '';
export const PRICE = Number(process.env.FULL_SCAN_PRICE_HALALAS || 2900);
export const CURRENCY = 'SAR';
export const payReady = Boolean(PK && SK);
export const payMode = SK.startsWith('sk_live_') ? 'live' : 'test';

export function createOrder(userId, url) {
  const id = crypto.randomUUID();
  db.prepare('INSERT INTO orders (id, user_id, url, amount, currency, created_at) VALUES (?,?,?,?,?,?)')
    .run(id, userId, url, PRICE, CURRENCY, Date.now());
  return {
    orderId: id, amount: PRICE, currency: CURRENCY, publishableKey: PK,
    callbackUrl: `${APP_URL}/payment/callback`,
    description: `VERO full scan ${id.slice(0, 8)}`,
    applePay: process.env.MOYASAR_APPLE_PAY === '1', mode: payMode
  };
}

// طلب مجاني لحساب المالك (OWNER_EMAILS): يشغّل الفحص الشامل مباشرة بدون دفع
export function ownerOrder(userId, url) {
  const id = crypto.randomUUID();
  db.prepare("INSERT INTO orders (id, user_id, url, amount, currency, status, pay_method, created_at) VALUES (?,?,?,0,?,'paid','owner',?)")
    .run(id, userId, url, CURRENCY, Date.now());
  runFull(id);
  return { orderId: id, free: true };
}

async function fetchPayment(id) {
  if (!/^[0-9a-f-]{36}$/i.test(String(id))) throw new Error('BAD_PAYMENT_ID');
  const r = await fetch(`https://api.moyasar.com/v1/payments/${id}`, {
    headers: { authorization: 'Basic ' + Buffer.from(SK + ':').toString('base64') }
  });
  if (!r.ok) throw new Error(`MOYASAR_${r.status}`);
  return r.json();
}

// يُستدعى من صفحة الرجوع ومن الـ webhook. آمن للتكرار: الطلب يُعلَّم مدفوعاً مرة واحدة فقط.
export async function processPayment(paymentId) {
  const p = await fetchPayment(paymentId);
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(p.metadata?.order_id || '');
  if (!order) return { ok: false, reason: 'ORDER_NOT_FOUND' };
  if (p.status !== 'paid') return { ok: false, order, reason: p.status, message: p.source?.message };
  if (p.amount !== order.amount || p.currency !== order.currency) {
    console.error(`[pay] مبلغ غير مطابق للطلب ${order.id}: ${p.amount} ${p.currency}`);
    return { ok: false, order, reason: 'AMOUNT_MISMATCH' };
  }
  const upd = db.prepare(`UPDATE orders SET status = 'paid', payment_id = ?, pay_method = ?, paid_at = ? WHERE id = ? AND status = 'pending'`)
    .run(p.id, p.source?.company || p.source?.type || '', Date.now(), order.id);
  if (upd.changes) {
    console.log(`[pay] تم الدفع للطلب ${order.id} (${p.id})`);
    runFull(order.id);
    sendReceipt(order.id, p).catch(e => console.error('[pay] الإيصال:', e.message));
  }
  return { ok: true, order: db.prepare('SELECT * FROM orders WHERE id = ?').get(order.id) };
}

async function runFull(orderId) {
  const o = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  db.prepare("UPDATE orders SET status = 'scanning' WHERE id = ?").run(orderId);
  try {
    const result = await fullScan(o.url);
    const sid = db.prepare("INSERT INTO scans (user_id, url, score, result, created_at, kind) VALUES (?,?,?,?,?, 'full')")
      .run(o.user_id, result.url, result.score, JSON.stringify(result), Date.now()).lastInsertRowid;
    db.prepare("UPDATE orders SET status = 'done', scan_id = ? WHERE id = ?").run(Number(sid), orderId);
  } catch (e) {
    console.error('[full-scan]', e);
    db.prepare("UPDATE orders SET status = 'scan_failed', error = ? WHERE id = ?").run(String(e.message), orderId);
  }
}
// إعادة المحاولة لطلب مدفوع فشل فحصه (المستخدم لا يدفع مرة ثانية)
export function retryFull(orderId) { runFull(orderId); }

async function sendReceipt(orderId, p) {
  const o = db.prepare('SELECT o.*, u.name, u.email FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?').get(orderId);
  const amount = (o.amount / 100).toFixed(2);
  const card = p.source?.number ? ` (${String(p.source.number).slice(-4)}••••)` : '';
  const row = (k, v) => `<tr><td style="padding:8px 0;color:#9AA5A0">${k}</td><td style="padding:8px 0;text-align:left;direction:ltr">${v}</td></tr>`;
  const html = layout({
    title: 'إيصال الدفع — الفحص الشامل',
    body: `<p style="margin:0 0 16px;font-size:16px;line-height:1.9;color:#C9D1CD">شكراً ${o.name.replace(/[<>&"']/g, '')}، استلمنا دفعتك وبدأنا الفحص الشامل لموقعك.</p>
<table role="presentation" width="100%" style="font-size:15px;color:#F2F5F3;border-top:1px solid #1C2226;border-bottom:1px solid #1C2226">
${row('رقم الطلب', o.id.slice(0, 8).toUpperCase())}${row('الموقع', o.url.replace(/[<>&"']/g, ''))}${row('المبلغ', `${amount} SAR`)}
${row('طريقة الدفع', `${o.pay_method || p.source?.type || ''}${card}`)}${row('التاريخ', new Date(o.paid_at).toISOString().slice(0, 16).replace('T', ' '))}
${row('مرجع Moyasar', p.id)}</table>
<p style="margin:20px 0 0"><a href="${APP_URL}/#dashboard" style="display:inline-block;background:#00E2A5;color:#03140D;font-weight:700;text-decoration:none;border-radius:999px;padding:12px 24px">افتح التقرير</a></p>`,
    footer: 'هذا إيصال دفع وليس فاتورة ضريبية.'
  });
  await send(o.email, `إيصال الدفع من VERO — ${amount} ر.س`, html, `إيصال دفع VERO: ${amount} SAR — الطلب ${o.id.slice(0, 8)} — مرجع ${p.id}`);
}
