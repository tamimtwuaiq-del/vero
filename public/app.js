{
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
const AR = n => String(n);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = ms => new Promise(r => setTimeout(r, ms));
let me = null;

async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({ ok: false, error: 'خطأ في الاتصال بالخادم.' }));
  if (!j.ok) { const e = new Error(j.error || 'حدث خطأ.'); e.status = r.status; throw e; }
  if (j.demo) setTimeout(() => showDemo(j.demo), 400);
  return j;
}
function showDemo(code) {
  let d = $('#demoCode'); if (!d) { d = document.createElement('div'); d.id = 'demoCode'; d.className = 'democode'; document.body.append(d); }
  d.innerHTML = `<b>نسخة تجريبية</b> — رمز التحقق: <span class="nums">${code}</span><button type="button" aria-label="إغلاق">×</button>`;
  d.querySelector('button').onclick = () => d.remove();
  const boxes = $$('#otpBoxes input'); if (boxes.length) $('#otpBoxes input').focus();
}
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(t._t); t._t = setTimeout(() => t.classList.remove('show'), 3200); }

/* ================= حركة البداية ================= */
async function intro() {
  const box = $('#intro'), brand = $('#brand img');
  const finish = () => { box.classList.add('out'); brand.style.opacity = 1; heroIn(); setTimeout(() => box.remove(), 800); };
  if (RM) return finish();
  brand.style.opacity = 0;
  let skipped = false;
  $('#skip').onclick = () => { skipped = true; finish(); };
  await sleep(3300); if (skipped || !$('#ilogo')) return;
  const logo = $('#ilogo'), a = logo.getBoundingClientRect(), b = brand.getBoundingClientRect();
  const s = b.width / a.width;
  logo.style.transition = 'transform .9s cubic-bezier(.7,0,.2,1)';
  logo.style.transform = `translate(${b.left + b.width / 2 - (a.left + a.width / 2)}px, ${b.top + b.height / 2 - (a.top + a.height / 2)}px) scale(${s})`;
  $('.itag').style.transition = 'opacity .4s'; $('.itag').style.opacity = 0;
  box.style.background = 'transparent'; box.style.transition = 'background .9s';
  await sleep(900); if (!skipped) finish();
}

/* ================= الصفحة الرئيسية ================= */
/* ---- الحركات ---- */
// العنوان يظهر كلمة كلمة
$$('.sw').forEach(el => { el.innerHTML = el.textContent.split(' ').map((w, i) => `<span class="wd" style="transition-delay:${i * 90}ms">${w}</span>`).join(' '); });
function heroIn() { $('#heroH1').classList.add('in'); }
// شريط متحرك بلا نهاية
$('#mtrack').innerHTML += $('#mtrack').innerHTML;
// كتابة آلية لروابط أمثلة
(async () => {
  const el = $('#typer'), list = ['my-store.sa', 'shop.example.com', 'clinic-riyadh.sa', 'app.startup.sa'];
  if (RM) return void (el.textContent = list[0]);
  for (let k = 0; ; k = (k + 1) % list.length) {
    for (const c of list[k]) { el.textContent += c; await sleep(70); }
    await sleep(1600);
    while (el.textContent) { el.textContent = el.textContent.slice(0, -1); await sleep(35); }
    await sleep(300);
  }
})();
// عدّاد الأرقام
const cObs = new IntersectionObserver(es => es.forEach(e => {
  if (!e.isIntersecting) return; cObs.unobserve(e.target);
  const t = +e.target.dataset.count, suf = e.target.dataset.suffix || '', t0 = performance.now();
  const step = now => { const p = Math.min(1, (now - t0) / 1400), v = Math.round(t * (1 - Math.pow(1 - p, 3))); e.target.textContent = AR(v) + suf; if (p < 1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}), { threshold: .6 });
$$('[data-count]').forEach(el => cObs.observe(el));
// الخطوات تضيء عند الوصول لها
const stObs = new IntersectionObserver(es => es.forEach(e => e.target.classList.toggle('lit', e.isIntersecting)), { rootMargin: '-35% 0px -35% 0px' });
$$('.step').forEach(el => stObs.observe(el));

if (matchMedia('(pointer:fine)').matches && !RM) {
  // مؤشر الماوس الأخضر
  const dot = $('#cDot'), rng = $('#cRing'), glow = $('#cGlow'); let mx = innerWidth / 2, my = innerHeight / 2, rx = mx, ry = my, last = 0;
  document.body.classList.add('cur');
  addEventListener('pointermove', e => {
    mx = e.clientX; my = e.clientY; dot.style.transform = `translate(${mx}px,${my}px)`;
    const now = performance.now();
    if (now - last > 40 && !$('#home-view').hidden && scrollY < innerHeight * .8) {
      last = now; const t = document.createElement('div'); t.className = 'trail';
      t.style.left = mx + 'px'; t.style.top = my + 'px'; document.body.append(t);
      t.addEventListener('animationend', () => t.remove());
    }
  }, { passive: true });
  (function loop() { rx += (mx - rx) * .18; ry += (my - ry) * .18; rng.style.transform = `translate(${rx}px,${ry}px)`; glow.style.transform = `translate(${rx}px,${ry}px)`; requestAnimationFrame(loop); })();
  const HOV = 'a,button,summary,label,input,.svc,.plan,.item';
  addEventListener('pointerover', e => document.body.classList.toggle('hovering', !!e.target.closest(HOV)));
  addEventListener('pointerdown', () => document.body.classList.add('pressing'));
  addEventListener('pointerup', () => document.body.classList.remove('pressing'));
  document.documentElement.addEventListener('pointerleave', () => document.body.classList.remove('cur'));
  document.documentElement.addEventListener('pointerenter', () => document.body.classList.add('cur'));

  // ضوء يتبع الماوس + بطاقات عائمة بعمق
  const hero = $('#home'), spot = $('#spot'), fl = $$('#floaters span');
  hero.addEventListener('pointermove', e => {
    const r = hero.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    spot.style.left = x + 'px'; spot.style.top = y + 'px';
    const dx = (x / r.width - .5) * 40, dy = (y / r.height - .5) * 40;
    fl.forEach(f => { const d = +f.dataset.d; f.style.transform = `translate(${dx * d}px,${dy * d}px)`; });
  });
  // بطاقات تميل مع الماوس
  $$('.tilt').forEach(c => {
    c.addEventListener('pointermove', e => {
      const r = c.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
      c.style.transform = `perspective(900px) rotateX(${(.5 - y) * 10}deg) rotateY(${(x - .5) * 10}deg) translateY(-4px)`;
      c.style.setProperty('--mx', x * 100 + '%'); c.style.setProperty('--my', y * 100 + '%');
    });
    c.addEventListener('pointerleave', () => { c.style.transform = ''; });
  });
  // أزرار مغناطيسية
  $$('.magnet,.nav .btn').forEach(b => {
    b.addEventListener('pointermove', e => { const r = b.getBoundingClientRect(); b.style.transform = `translate(${(e.clientX - r.left - r.width / 2) * .25}px,${(e.clientY - r.top - r.height / 2) * .35}px)`; });
    b.addEventListener('pointerleave', () => { b.style.transform = ''; });
  });
}

const pill = $('#pill'), ind = pill.querySelector('i'), links = [...pill.querySelectorAll('a')];
function markNav(a) { links.forEach(l => l.classList.toggle('on', l === a)); if (a) { ind.style.left = a.offsetLeft + 'px'; ind.style.width = a.offsetWidth + 'px'; ind.style.opacity = 1; } else ind.style.opacity = 0; }
const secs = links.map(l => document.querySelector(l.getAttribute('href')));
const navObs = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) markNav(links[secs.indexOf(e.target)]); }), { rootMargin: '-45% 0px -50% 0px' });
secs.forEach(s => navObs.observe(s));
const heroObs = new IntersectionObserver(es => es.forEach(e => e.isIntersecting && markNav(null)), { rootMargin: '-45% 0px -50% 0px' });
heroObs.observe($('#home'));

const hin = $('#hin'), mock = $('#mock'), fill = $('#trackFill'), steps = $('#steps');
function onScroll() {
  $('#nav').classList.toggle('solid', scrollY > 30);
  $('#progress').style.transform = `scaleX(${scrollY / Math.max(1, document.documentElement.scrollHeight - innerHeight)})`;
  if (RM || $('#home-view').hidden) return;
  const y = scrollY, h = innerHeight, p = Math.min(y / h, 1);
  hin.style.transform = `translateY(${y * .35}px) scale(${1 - p * .16})`; hin.style.opacity = 1 - p * 1.3;
  const r = mock.getBoundingClientRect(), q = Math.max(0, Math.min(1, 1 - (r.top - h * .15) / (h * .75)));
  mock.style.transform = `rotateX(${(1 - q) * 28}deg) scale(${.88 + q * .12})`;
  const sr = steps.getBoundingClientRect(), f = Math.max(0, Math.min(1, (h * .75 - sr.top) / (sr.height + h * .2)));
  fill.style.width = f * 100 + '%';
}
addEventListener('scroll', () => requestAnimationFrame(onScroll), { passive: true });

const rv = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('in'); rv.unobserve(e.target); } }), { threshold: .15 });
$$('.reveal').forEach((el, i) => { el.style.transitionDelay = (i % 4) * 90 + 'ms'; rv.observe(el); });

function ring(arc, numEl, score) {
  arc.style.strokeDashoffset = 314 * (1 - score / 100);
  arc.style.stroke = score >= 80 ? 'var(--brand)' : score >= 50 ? 'var(--medium)' : 'var(--critical)';
  if (RM) return void (numEl.textContent = AR(score));
  let n = 0; const iv = setInterval(() => { n = Math.min(score, n + 2); numEl.textContent = AR(n); if (n >= score) clearInterval(iv); }, 28);
}
let demoDone = false;
const demoObs = new IntersectionObserver(es => es.forEach(async e => {
  if (!e.isIntersecting || demoDone) return; demoDone = true;
  const rows = $$('#demoList .row');
  for (const r of rows) { await sleep(RM ? 0 : 450); r.classList.add('on'); }
  ring($('#demoArc'), $('#demoNum'), 74);
}), { threshold: .4 });
demoObs.observe(mock);

/* ================= التنقل بين الصفحات ================= */
function route() {
  const dash = location.hash === '#dashboard';
  if (dash && !me) { openAuth('login'); history.replaceState(null, '', '#home'); }
  const showDash = dash && me;
  $('#home-view').hidden = !!showDash; $('#dash-view').hidden = !showDash;
  $('#pill').style.visibility = showDash ? 'hidden' : '';
  if (showDash) { scrollTo(0, 0); renderDash(); }
}
addEventListener('hashchange', route);

const fullPrice = $('#fullPrice'), PRICE_HTML = fullPrice.innerHTML;
function setMe(u) {
  me = u; document.body.classList.toggle('authed', !!u);
  if (u) try { localStorage.setItem('veroKnown', '1'); } catch { }
  $('#pickPrice').textContent = u?.owner ? 'مجاني لك' : '29 ر.س';
  // حساب المالك فحصه الشامل مجاني، فلا نعرض له السعر
  fullPrice.innerHTML = u?.owner ? '<span class="blaka">مجاني</span> <small>لحسابك كمالك</small>' : PRICE_HTML;
}

/* ================= نافذة الدخول ================= */
const modal = $('#authModal');
let otpState = null, resendTimer = null;
function showPane(id) {
  $$('#authModal .pane').forEach(p => p.hidden = p.id !== id);
  const p = $('#' + id); p.querySelector('.err') && (p.querySelector('.err').textContent = '');
  setTimeout(() => p.querySelector('input:not([type=checkbox])')?.focus(), 60);
}
function openAuth(kind) { modal.hidden = false; showPane(kind === 'login' ? 'pLogin' : 'pSignup'); document.body.style.overflow = 'hidden'; }
function closeAuth() { modal.hidden = true; document.body.style.overflow = ''; }
$$('[data-open]').forEach(b => b.addEventListener('click', () => openAuth(b.dataset.open)));
$$('[data-pane]').forEach(b => b.addEventListener('click', () => showPane(b.dataset.pane)));
modal.addEventListener('click', e => { if (e.target === modal || e.target.closest('[data-close]')) closeAuth(); });
addEventListener('keydown', e => { if (e.key === 'Escape' && !modal.hidden) closeAuth(); });

function busy(form, on) { const b = form.querySelector('button[type=submit]'); b.disabled = on; b.dataset.t ??= b.textContent; b.textContent = on ? 'لحظة…' : b.dataset.t; }
function err(form, msg) { form.querySelector('.err').textContent = msg; }

$('#sPass').addEventListener('input', e => {
  const v = e.target.value; let s = 0;
  if (v.length >= 8) s++; if (/\d/.test(v)) s++; if (/[A-Z]/.test(v) || /[^\w]/.test(v)) s++; if (v.length >= 12) s++;
  $('#meter').style.width = v ? (s + 1) * 20 + '%' : 0;
  $('#meter').style.background = ['#FF6B67', '#FF6B67', '#FFB36B', '#00E2A5', '#5EEAD4'][s];
  $('#meterTxt').textContent = v ? 'القوة: ' + ['ضعيفة جداً', 'ضعيفة', 'مقبولة', 'قوية', 'قوية جداً'][s] : '8 أحرف على الأقل وفيها رقم';
});

$('#pSignup').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target; err(f, '');
  if (!$('#sTerms').checked) return err(f, 'يلزم الموافقة على الشروط وسياسة الخصوصية.');
  busy(f, true);
  try {
    const r = await api('/api/signup', { name: $('#sName').value, email: $('#sEmail').value, password: $('#sPass').value, terms: true, marketing: $('#sMk').checked });
    goOtp(r.email, r.purpose, r.wait);
  } catch (x) { err(f, x.message); } finally { busy(f, false); }
});
$('#pLogin').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target; err(f, ''); busy(f, true);
  try { const r = await api('/api/login', { email: $('#lEmail').value, password: $('#lPass').value }); goOtp(r.email, r.purpose, r.wait); }
  catch (x) { err(f, x.message); } finally { busy(f, false); }
});
$('#pForgot').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target; err(f, ''); busy(f, true);
  try { const r = await api('/api/forgot', { email: $('#fEmail').value }); goOtp(r.email, 'reset'); }
  catch (x) { err(f, x.message); } finally { busy(f, false); }
});

// مربعات الرمز
const boxes = $('#otpBoxes');
boxes.innerHTML = Array.from({ length: 6 }, (_, i) => `<input inputmode="numeric" aria-label="الرقم ${i + 1}" ${i ? '' : 'autocomplete="one-time-code"'}>`).join('');
const cells = [...boxes.children];
const code = () => cells.map(c => c.value).join('');
let submitting = false;
function autoSubmit() { if (code().length === 6 && !submitting) $('#pOtp').requestSubmit(); }
// يوزّع الأرقام ابتداءً من المربع "from" (يدعم الكتابة السريعة واللصق والتعبئة التلقائية)
function fillCode(d, from = 0) {
  d = d.replace(/\D/g, '');
  d.split('').slice(0, 6 - from).forEach((x, j) => cells[from + j].value = x);
  cells[Math.min(from + d.length, 5)].focus();
  autoSubmit();
}
cells.forEach((c, i) => {
  c.addEventListener('beforeinput', e => {
    if (e.inputType === 'insertText' && e.data) { e.preventDefault(); fillCode(e.data, i); }
  });
  c.addEventListener('input', () => { if (c.value.length > 1 || /\D/.test(c.value)) { const v = c.value; c.value = ''; fillCode(v, i); } });
  c.addEventListener('keydown', e => {
    if (e.key === 'Backspace') { e.preventDefault(); if (c.value) c.value = ''; else if (i) { cells[i - 1].value = ''; cells[i - 1].focus(); } }
  });
  c.addEventListener('paste', e => { e.preventDefault(); fillCode(e.clipboardData.getData('text') || '', 0); });
});

function startResend(sec = 60) {
  const b = $('#resend'); clearInterval(resendTimer); b.disabled = true;
  let s = sec; const tick = () => { b.textContent = `إعادة الإرسال بعد ${AR(s)} ث`; if (s-- <= 0) { clearInterval(resendTimer); b.disabled = false; b.textContent = 'إعادة الإرسال'; } };
  tick(); resendTimer = setInterval(tick, 1000);
}
function goOtp(email, purpose, wait) {
  otpState = { email, purpose };
  $('#otpEmail').textContent = email;
  $('#newPassWrap').hidden = purpose !== 'reset';
  cells.forEach(c => c.value = '');
  showPane('pOtp'); setTimeout(() => cells[0].focus(), 80);
  startResend(wait || 60);
  if (wait) toast('أرسلنا لك رمزاً قبل قليل، استخدمه.');
}
$('#resend').addEventListener('click', async () => {
  try { const r = await api('/api/resend', otpState); startResend(r.wait || 60); toast(r.wait ? 'انتظر قليلاً قبل طلب رمز جديد.' : 'أرسلنا رمزاً جديداً ✓'); }
  catch (x) { err($('#pOtp'), x.message); }
});
$('#changeEmail').addEventListener('click', () => showPane(otpState?.purpose === 'login' ? 'pLogin' : 'pSignup'));
$('#pOtp').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target; err(f, '');
  if (code().length !== 6) return err(f, 'اكتب الرمز كاملاً (6 أرقام).');
  if (submitting) return;
  submitting = true; busy(f, true);
  try {
    const r = otpState.purpose === 'reset'
      ? await api('/api/reset', { email: otpState.email, code: code(), password: $('#newPass').value })
      : await api('/api/verify', { ...otpState, code: code() });
    setMe(r.user); showPane('pDone');
    await sleep(1400); closeAuth(); location.hash = '#dashboard'; route();
  } catch (x) {
    err(f, x.message); boxes.classList.remove('shake'); void boxes.offsetWidth; boxes.classList.add('shake');
    cells.forEach(c => c.value = ''); cells[0].focus();
  } finally { submitting = false; busy(f, false); }
});

$('#logout').addEventListener('click', async () => { await api('/api/logout', {}).catch(() => {}); setMe(null); location.hash = '#home'; route(); toast('تم تسجيل الخروج'); });

/* ================= الفحص ================= */
const goDash = () => { location.hash = '#dashboard'; route(); };
// من سجّل قبل على هذا الجهاز تظهر له نافذة الدخول، والجديد نافذة التسجيل
const startAuth = () => { let known; try { known = localStorage.getItem('veroKnown'); } catch { } openAuth(known ? 'login' : 'signup'); };
const pickPlan = v => { $(`input[name=plan][value=${v}]`).checked = true; syncPlan(); };
function syncPlan() { $('#dashForm button').textContent = $('input[name=plan]:checked').value === 'full' ? 'متابعة الطلب' : 'افحص الآن'; }
$$('input[name=plan]').forEach(i => i.addEventListener('change', syncPlan));
$$('[data-start]').forEach(b => b.addEventListener('click', () => me ? goDash() : startAuth()));
$$('[data-full]').forEach(b => b.addEventListener('click', () => { pickPlan('full'); me ? (goDash(), $('#dashUrl').focus()) : startAuth(); }));

/* ================= الدفع عبر Moyasar ================= */
const payModal = $('#payModal');
let mysrLoaded = null;
function loadMoyasar() {
  return mysrLoaded ??= new Promise((ok, no) => {
    const V = '1.19.0', l = document.createElement('link');
    l.rel = 'stylesheet'; l.href = `https://cdn.moyasar.com/mpf/${V}/moyasar.css`; document.head.append(l);
    const s = document.createElement('script'); s.src = `https://cdn.moyasar.com/mpf/${V}/moyasar.js`;
    s.onload = ok; s.onerror = () => { mysrLoaded = null; no(new Error('تعذّر تحميل نموذج الدفع، تأكد من الاتصال.')); };
    document.head.append(s);
  });
}
function closePay() { payModal.hidden = true; document.body.style.overflow = ''; }
payModal.addEventListener('click', e => { if (e.target === payModal || e.target.closest('[data-close]')) closePay(); });
addEventListener('keydown', e => { if (e.key === 'Escape' && !payModal.hidden) closePay(); });

const SAR = h => (h / 100).toFixed(h % 100 ? 2 : 0);
let shop = { pay: false, price: 2900, mode: 'test' }, payUrl = '';
const loadShop = () => api('/api/config').then(r => { shop = r; }).catch(() => {});

// ملخص الطلب أولاً، ثم الدفع. لا يُنشأ طلب ولا يبدأ فحص قبل تأكيد العميل.
async function openPay(url) {
  if (!me) return openAuth('signup');
  let host; try { host = new URL(/^https?:/i.test(url) ? url : 'https://' + url).host; if (!host.includes('.')) throw 0; } catch { return toast('الرابط غير صحيح.'); }
  await loadShop();
  payUrl = url;
  const free = me.owner, go = $('#payGo');
  $('#payUrl').textContent = host;
  $('#payAmt').textContent = SAR(shop.price);
  $('#payOff').hidden = !free; $('#payOffAmt').textContent = '-' + SAR(shop.price);
  $('#payTot').textContent = free ? '0' : SAR(shop.price);
  $('#testNote').hidden = free || !shop.pay || shop.mode !== 'test';
  $('#payBy').hidden = free || !shop.pay;
  $('#payErr').textContent = free || shop.pay ? '' : 'الدفع الإلكتروني غير متاح حالياً. لن يُخصم منك أي مبلغ.';
  $('.mysr-form').hidden = true; $('.mysr-form').innerHTML = '';
  go.hidden = false; go.disabled = !free && !shop.pay;
  go.textContent = free ? 'أكّد الطلب وابدأ الفحص' : 'متابعة للدفع';
  payModal.hidden = false; document.body.style.overflow = 'hidden'; go.focus();
}
$('#payGo').addEventListener('click', async () => {
  const go = $('#payGo'), box = $('.mysr-form'); go.disabled = true; $('#payErr').textContent = '';
  try {
    const o = await api('/api/orders', { url: payUrl });
    if (o.free) { closePay(); return watchOrder(o.orderId, true); }
    go.hidden = true; box.hidden = false;
    await loadMoyasar();
    const methods = ['creditcard', 'stcpay']; if (o.applePay) methods.splice(1, 0, 'applepay');
    Moyasar.init({
      element: box, amount: o.amount, currency: o.currency, description: o.description,
      publishable_api_key: o.publishableKey, callback_url: o.callbackUrl,
      methods, supported_networks: ['mada', 'visa', 'mastercard'], language: 'ar',
      metadata: { order_id: o.orderId },
      ...(o.applePay ? { apple_pay: { country: 'SA', label: 'VERO', validate_merchant_url: 'https://api.moyasar.com/v1/applepay/initiate' } } : {}),
      on_failure: e => { $('#payErr').textContent = typeof e === 'string' ? e : (e?.message || 'لم يكتمل الدفع.'); }
    });
  } catch (x) { $('#payErr').textContent = x.message; go.hidden = false; go.disabled = false; box.hidden = true; }
});

// الرجوع من Moyasar: ?order=… أو ?payfail=…
async function afterPayment() {
  const q = new URLSearchParams(location.search), oid = q.get('order'), fail = q.get('payfail');
  if (!oid && !fail) return;
  history.replaceState(null, '', '/#dashboard');
  if (fail) return toast('لم يكتمل الدفع: ' + fail);
  watchOrder(oid);
}
// يتابع الفحص الشامل حتى يجهز. free: حساب المالك بدون دفع
async function watchOrder(oid, free) {
  const area = $('#scanArea');
  area.innerHTML = `<div class="card scanning"><svg viewBox="0 0 80 80" class="okmark" aria-hidden="true"><circle cx="40" cy="40" r="36"/><path d="M24 41 l11 11 l21 -24"/></svg>
    <div class="stageTxt">${free ? 'بدأ الفحص الشامل' : 'تم الدفع بنجاح ✓'}</div><div class="muted" id="fstg">ننزّل ملفات موقعك ونحللها، قد يأخذ عدة دقائق</div><div class="radar"></div></div>`;
  for (let i = 0; i < 270; i++) {
    try {
      const r = await api('/api/orders/' + oid);
      if (r.order.status === 'done' && r.result) { showResult(r.result); loadHistory(); loadOrders(); toast(free ? 'جهز التقرير الشامل' : 'أرسلنا إيصال الدفع على إيميلك'); return; }
      if (r.order.status === 'scan_failed') {
        area.innerHTML = `<div class="card scanning"><div class="stageTxt">تعذّر إكمال الفحص الشامل.</div><p class="muted">${free ? 'أعد المحاولة.' : 'دفعتك محفوظة، أعد المحاولة بدون دفع.'}</p><button class="btn w" type="button" id="retryFull">أعد الفحص</button></div>`;
        $('#retryFull').onclick = async () => { await api(`/api/orders/${oid}/retry`, {}).catch(x => toast(x.message)); watchOrder(oid, free); };
        return;
      }
    } catch (x) { if (x.status === 404) return toast(x.message); }
    await sleep(2000);
  }
}

function renderDash() {
  $('#uname').textContent = me.name;
  $('#mkPref').checked = !!me.marketing;
  loadHistory();
  loadOrders();
}
$('#mkPref').addEventListener('change', async e => {
  try { await api('/api/preferences', { marketing: e.target.checked }); me.marketing = e.target.checked ? 1 : 0; toast(e.target.checked ? 'سترسل لك النصائح والعروض كل يومين' : 'أوقفنا الرسائل الإعلانية'); }
  catch (x) { toast(x.message); e.target.checked = !e.target.checked; }
});
$('#dashForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#dashUrl').value.trim(); if (!v) return $('#dashUrl').focus(); $('input[name=plan]:checked').value === 'full' ? openPay(v) : runScan(v); });

const STAGES = ['نتصل بموقعك…', 'نفحص شهادة SSL…', 'نقرأ ترويسات الأمان…', 'نقيس سرعة التحميل…', 'نتحقق من الروابط…', 'ننزّل ملفات الموقع ونقرأها…', 'نجهّز التقرير…'];
async function runScan(url) {
  const area = $('#scanArea'), btn = $('#dashForm button');
  btn.disabled = true;
  area.innerHTML = `<div class="card scanning"><div class="radar"></div><div class="stageTxt" id="stg">${STAGES[0]}</div><div class="muted" dir="ltr">${esc(url)}</div></div>`;
  let i = 0; const iv = setInterval(() => { const s = $('#stg'); if (s) s.textContent = STAGES[Math.min(++i, STAGES.length - 1)]; }, 1800);
  try { const r = await api('/api/scan', { url }); showResult(r.result); loadHistory(); }
  catch (x) { area.innerHTML = `<div class="card scanning"><div class="stageTxt">${esc(x.message)}</div></div>`; if (x.status === 401) { setMe(null); route(); } }
  finally { clearInterval(iv); btn.disabled = false; }
}

const LV = { critical: 'حرج', medium: 'متوسط', note: 'ملاحظة', pass: 'سليم' };
const EV = e => e ? `<div class="ev"><div class="evf" dir="ltr">${esc(e.file)}${e.line ? `:${AR(e.line)}` : ''}</div><code dir="auto">${esc(e.quote)}</code></div>` : '';
const REFS = a => a?.length ? `<div class="refs">المرجع: ${a.map(x => `<a href="${esc(x.u)}" target="_blank" rel="noopener">${esc(x.t)}</a>`).join('، ')}</div>` : '';
const SZ = n => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
const AIF = { full: 'قرأه الذكاء الاصطناعي', part: 'قرأ الذكاء الاصطناعي أوله' };
const aiCard = a => !a ? '' : a.status === 'ok' ? `<div class="card aibox"><div class="aih"><span class="chip pass">تحليل الذكاء الاصطناعي</span><span class="muted">${esc(a.siteType)}</span></div>
  <p>${esc(a.summary)}</p>${a.priorities.length ? `<b>ابدأ بهذه:</b><ol>${a.priorities.map(p => `<li>${esc(p)}</li>`).join('')}</ol>` : ''}
  <div class="muted small">قرأ ${AR(a.read)} ملف من موقعك، وكل ملاحظة تحققنا أن دليلها موجود فعلاً في الملف.</div></div>`
  : `<div class="card aibox muted">${a.status === 'failed' ? 'تعذّر تحليل الذكاء الاصطناعي لهذا الفحص. باقي النتائج كاملة.' : 'تحليل الذكاء الاصطناعي غير مفعّل حالياً. النتائج التالية من الفحص الآلي.'}</div>`;
const fileCard = r => !r.files?.length ? '' : `<details class="card fbox"><summary>الملفات التي قرأناها من الموقع <span class="nums">${AR(r.files.length)}</span></summary>
  ${r.filesTotal > r.files.length ? `<div class="muted small">من أصل ${AR(r.filesTotal)} ملف تستدعيه الصفحات.</div>` : ''}
  ${r.files.map(f => `<div class="frow"><span dir="ltr">${esc(f.name)}</span><span class="nums small muted">${f.status || '—'} · ${SZ(f.size)}</span>${AIF[f.ai] ? `<span class="chip pass">${AIF[f.ai]}</span>` : ''}</div>`).join('')}</details>`;
function showResult(r) {
  const groups = [...new Set(r.items.map(i => i.group))];
  const list = groups.map(g => `<div class="grp">${esc(g)}</div>` + r.items.filter(i => i.group === g).map(i => `
    <details class="item"><summary><span>${esc(i.title)}${i.ai ? ' <i class="aitag">ذكاء اصطناعي</i>' : ''}</span><span class="chip ${i.level}">${LV[i.level]}</span></summary>
    <div class="det">${esc(i.detail)}${EV(i.ev)}${REFS(i.refs)}${i.fix ? `<div class="fix">الحل: ${esc(i.fix)}</div>` : ''}</div></details>`).join('')).join('');
  $('#scanArea').innerHTML = `
  <div class="result">
    <div class="card ring-card">
      <div class="rw"><svg viewBox="0 0 120 120" class="ring" aria-hidden="true"><circle cx="60" cy="60" r="50" class="trk"/><circle cx="60" cy="60" r="50" class="arc" id="rArc"/></svg>
      <div class="ring-num nums" id="rNum">0</div></div>
      <div class="muted">مؤشر الجاهزية</div>
      <div class="muted small" dir="ltr">${esc(r.host)}</div>
      ${r.full ? `<span class="fullbadge">فحص شامل · ${AR(r.pages)} صفحة</span>` : ''}
      <div class="counts">
        <div><b class="nums" style="color:var(--critical)">${AR(r.counts.critical)}</b>حرجة</div>
        <div><b class="nums" style="color:var(--medium)">${AR(r.counts.medium)}</b>متوسطة</div>
        <div><b class="nums" style="color:var(--note)">${AR(r.counts.note)}</b>ملاحظات</div>
        <div><b class="nums" style="color:var(--pass)">${AR(r.counts.pass)}</b>سليمة</div>
      </div>
    </div>
    <div class="rcol">${aiCard(r.ai)}<div class="card"><div class="items">${list}</div>
      ${r.full ? '' : `<div class="lock"><div><b>${r.legalLocked ? `${AR(r.legalLocked)} من المتطلبات السعودية لم نجدها في صفحتك الرئيسية` : 'افحص المتطلبات السعودية وأمان موقعك بعمق'}</b><div class="muted small">تفاصيلها وطريقة إصلاحها في الفحص الشامل.</div></div><button class="btn w" type="button" data-full2>افتح الفحص الشامل</button></div>`}
    </div>${fileCard(r)}</div>
  </div>`;
  requestAnimationFrame(() => ring($('#rArc'), $('#rNum'), r.score));
  $('[data-full2]')?.addEventListener('click', () => openPay(r.url));
}

async function loadHistory() {
  try {
    const { scans } = await api('/api/scans');
    $('#history').innerHTML = scans.length ? scans.map(s => `<button type="button" data-id="${s.id}"><span dir="ltr">${esc(new URL(s.url).host)}</span><span class="muted small">${new Date(s.created_at).toLocaleString('ar-SA-u-nu-latn-ca-gregory', { dateStyle: 'medium', timeStyle: 'short' })}</span><span>${s.kind === 'full' ? '<span class="chip pass">شامل</span> ' : ''}<span class="nums" style="font-size:24px">${AR(s.score)}</span></span></button>`).join('')
      : '<p class="muted">لا توجد فحوصات بعد.</p>';
  } catch { }
}
const OST = { paid: ['مؤكد', 'pass'], scanning: ['جارٍ الفحص', 'note'], done: ['مكتمل', 'pass'], scan_failed: ['تعذّر الفحص', 'critical'] };
async function loadOrders() {
  try {
    const { orders } = await api('/api/orders');
    $('#ordersBox').hidden = !orders.length;
    $('#orders').innerHTML = orders.map(o => `<button type="button" data-id="${o.scan_id || ''}"><span><span class="nums small">#${esc(o.id.slice(0, 8).toUpperCase())}</span> <span dir="ltr">${esc(new URL(o.url).host)}</span></span><span class="muted small">${new Date(o.created_at).toLocaleString('ar-SA-u-nu-latn-ca-gregory', { dateStyle: 'medium', timeStyle: 'short' })}</span><span><span class="chip ${OST[o.status][1]}">${OST[o.status][0]}</span> <span class="nums">${SAR(o.amount)}</span> ر.س</span></button>`).join('');
  } catch { }
}
for (const id of ['#history', '#orders']) $(id).addEventListener('click', async e => {
  const b = e.target.closest('[data-id]'); if (!b?.dataset.id) return;
  try { const r = await api('/api/scans/' + b.dataset.id); showResult(r.result); scrollTo({ top: 0, behavior: RM ? 'auto' : 'smooth' }); } catch (x) { toast(x.message); }
});

/* ================= التشغيل ================= */
(async () => {
  try { const r = await api('/api/me'); setMe(r.user); } catch { setMe(null); }
  const back = /[?&](order|payfail)=/.test(location.search);
  if (me && !location.hash && !back) history.replaceState(null, '', '#dashboard'); // مسجّل على هذا الجهاز: لوحته مباشرة
  if (back) document.querySelector('#intro')?.remove(), $('#brand img').style.opacity = 1, heroIn();
  route(); onScroll();
  requestAnimationFrame(() => markNav(null));
  if (back && me) afterPayment(); else intro();
})();
}
