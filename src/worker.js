import COURSE_HTML from "./course.html";

const COOKIE = "gu_session";
const SESSION_DAYS = 30;
const CONTACT = "liampikey22@gmail.com";
const enc = new TextEncoder();

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    try {
      if (path === "/api/stripe-webhook" && request.method === "POST") return stripeWebhook(request, env);
      if (path === "/api/login" && request.method === "POST") return login(request, env);
      if (path === "/api/register" && request.method === "POST") return register(request, env);
      if (path === "/api/logout" && request.method === "POST") return logout(request, env);
      if (path === "/login") {
        if (await currentUser(request, env)) return redirect("/course");
        return page("Log in", loginForm());
      }
      if (path === "/unlock") return unlock(url, env);
      if (path === "/course") return course(request, env);
      if (path.startsWith("/access-")) return redirect("/login");
      return env.ASSETS.fetch(request);
    } catch (err) {
      console.log("error", err && err.stack);
      return page("Something went wrong", `<h1>Something went wrong</h1><p>Please try again. If it keeps happening, email <b>${CONTACT}</b>.</p>`, 500);
    }
  },
};

/* ---------- Stripe webhook: records paid purchases ---------- */
async function stripeWebhook(request, env) {
  const body = await request.text();
  const header = request.headers.get("stripe-signature") || "";
  const secret = await config(env, "stripe_webhook_secret");
  if (!secret || !(await validStripeSignature(body, header, secret))) return new Response("bad signature", { status: 400 });

  const event = JSON.parse(body);
  if (event.type === "checkout.session.completed" || event.type === "checkout.session.async_payment_succeeded") {
    const s = event.data.object;
    const link = await config(env, "payment_link");
    const email = ((s.customer_details && s.customer_details.email) || s.customer_email || "").trim().toLowerCase();
    if (s.payment_status === "paid" && s.payment_link === link && email) {
      await env.DB.prepare("INSERT OR IGNORE INTO purchases (session_id, email, amount, created) VALUES (?, ?, ?, ?)")
        .bind(s.id, email, s.amount_total || 0, now()).run();
    }
  }
  return new Response("ok");
}

async function validStripeSignature(body, header, secret) {
  const parts = {};
  const v1 = [];
  for (const kv of header.split(",")) {
    const [k, v] = kv.split("=");
    if (k === "v1") v1.push(v); else parts[k] = v;
  }
  const t = parseInt(parts.t, 10);
  if (!t || !v1.length || Math.abs(now() - t) > 300) return false;
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = hex(await crypto.subtle.sign("HMAC", key, enc.encode(`${t}.${body}`)));
  return v1.some((s) => safeEqual(s, sig));
}

/* ---------- After checkout: create the login ---------- */
async function unlock(url, env) {
  const sid = url.searchParams.get("session_id") || "";
  if (!/^cs_(live|test)_[A-Za-z0-9]+$/.test(sid)) return redirect("/login");
  const p = await env.DB.prepare("SELECT email, claimed FROM purchases WHERE session_id = ?").bind(sid).first();
  if (!p) {
    return page("Confirming your payment", `
      <h1>Confirming your payment…</h1>
      <p>This usually takes a few seconds. This page will refresh by itself.</p>
      <p class="muted">Still here after a couple of minutes? Email <b>${CONTACT}</b> with the email you paid with.</p>`,
      200, `<meta http-equiv="refresh" content="3">`);
  }
  const existing = await env.DB.prepare("SELECT email FROM users WHERE email = ?").bind(p.email).first();
  if (p.claimed || existing) {
    return page("You're all set", `<h1>You already have a login</h1><p>Log in with <b>${esc(p.email)}</b> and your password.</p><a class="btn" href="/login">Log in</a>`);
  }
  return page("Create your login", registerForm(sid, p.email));
}

async function register(request, env) {
  const f = await request.formData();
  const sid = String(f.get("session_id") || "");
  const pw = String(f.get("password") || "");
  const pw2 = String(f.get("password2") || "");
  const p = await env.DB.prepare("SELECT email, claimed FROM purchases WHERE session_id = ?").bind(sid).first();
  if (!p) return redirect("/login");
  if (p.claimed) return redirect("/login");
  if (pw.length < 8) return page("Create your login", registerForm(sid, p.email, "Your password needs at least 8 characters."), 400);
  if (pw !== pw2) return page("Create your login", registerForm(sid, p.email, "Those passwords don't match."), 400);

  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  const hash = await hashPassword(pw, salt);
  const claim = await env.DB.prepare("UPDATE purchases SET claimed = 1 WHERE session_id = ? AND claimed = 0").bind(sid).run();
  if (!claim.meta.changes) return redirect("/login");
  await env.DB.prepare("INSERT OR IGNORE INTO users (email, salt, hash, session_id, created) VALUES (?, ?, ?, ?, ?)")
    .bind(p.email, salt, hash, sid, now()).run();
  return startSession(env, p.email);
}

/* ---------- Login / logout ---------- */
async function login(request, env) {
  const f = await request.formData();
  const email = String(f.get("email") || "").trim().toLowerCase();
  const pw = String(f.get("password") || "");
  const ip = request.headers.get("cf-connecting-ip") || "x";

  if (await tooManyAttempts(env, `ip:${ip}`, 20) || await tooManyAttempts(env, `em:${email}`, 8)) {
    return page("Log in", loginForm("Too many attempts. Wait 15 minutes and try again.", email), 429);
  }
  const u = email && await env.DB.prepare("SELECT salt, hash FROM users WHERE email = ?").bind(email).first();
  if (!u || !safeEqual(await hashPassword(pw, u.salt), u.hash)) {
    return page("Log in", loginForm("That email and password don't match.", email), 401);
  }
  return startSession(env, email);
}

async function logout(request, env) {
  const t = getCookie(request, COOKIE);
  if (t) await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(t).run();
  return new Response(null, { status: 303, headers: { Location: "/login", "Set-Cookie": `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` } });
}

async function startSession(env, email) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const expires = now() + SESSION_DAYS * 86400;
  await env.DB.prepare("INSERT INTO sessions (token, email, expires) VALUES (?, ?, ?)").bind(token, email, expires).run();
  await env.DB.prepare("DELETE FROM sessions WHERE expires < ?").bind(now()).run();
  return new Response(null, {
    status: 303,
    headers: { Location: "/course", "Set-Cookie": `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}` },
  });
}

async function currentUser(request, env) {
  const t = getCookie(request, COOKIE);
  if (!t || !/^[a-f0-9]{64}$/.test(t)) return null;
  const s = await env.DB.prepare("SELECT email FROM sessions WHERE token = ? AND expires > ?").bind(t, now()).first();
  return s ? s.email : null;
}

/* ---------- The course (only for logged-in buyers) ---------- */
async function course(request, env) {
  if (!(await currentUser(request, env))) return redirect("/login");
  return new Response(COURSE_HTML, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, no-store", "X-Robots-Tag": "noindex" } });
}

/* ---------- Helpers ---------- */
async function tooManyAttempts(env, key, limit) {
  const t = now();
  const row = await env.DB.prepare("SELECT count, reset FROM attempts WHERE key = ?").bind(key).first();
  if (!row || row.reset < t) {
    await env.DB.prepare("INSERT OR REPLACE INTO attempts (key, count, reset) VALUES (?, 1, ?)").bind(key, t + 900).run();
    return false;
  }
  await env.DB.prepare("UPDATE attempts SET count = count + 1 WHERE key = ?").bind(key).run();
  return row.count + 1 > limit;
}

async function hashPassword(pw, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unhex(saltHex), iterations: 100000 }, key, 256);
  return hex(bits);
}

async function config(env, k) {
  const r = await env.DB.prepare("SELECT v FROM config WHERE k = ?").bind(k).first();
  return r ? r.v : null;
}

function getCookie(request, name) {
  const c = request.headers.get("cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? m[1] : null;
}

const now = () => Math.floor(Date.now() / 1000);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const redirect = (to) => new Response(null, { status: 303, headers: { Location: to } });

/* ---------- Pages ---------- */
function loginForm(error = "", email = "") {
  return `
    <h1>Log in to the course</h1>
    <p class="muted">Use the email you paid with and the password you set after checkout.</p>
    ${error ? `<div class="err">${esc(error)}</div>` : ""}
    <form method="post" action="/api/login">
      <label>Email<input type="email" name="email" required autocomplete="email" value="${esc(email)}"></label>
      <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
      <button class="btn" type="submit">Log in</button>
    </form>
    <p class="muted small">Forgot your password? Email <b>${CONTACT}</b> from the email you paid with and we'll reset it.</p>
    <p class="muted small">Not bought it yet? <a href="/#buy">Get the course — £19</a></p>`;
}

function registerForm(sid, email, error = "") {
  return `
    <h1>Payment confirmed 🎉</h1>
    <p class="muted">Set a password so you can get back into the course any time.</p>
    ${error ? `<div class="err">${esc(error)}</div>` : ""}
    <form method="post" action="/api/register">
      <input type="hidden" name="session_id" value="${esc(sid)}">
      <label>Email<input type="email" value="${esc(email)}" readonly autocomplete="username"></label>
      <label>Password (at least 8 characters)<input type="password" name="password" required minlength="8" autocomplete="new-password"></label>
      <label>Password again<input type="password" name="password2" required minlength="8" autocomplete="new-password"></label>
      <button class="btn" type="submit">Create login and start the course</button>
    </form>`;
}

function page(title, inner, status = 200, head = "") {
  return new Response(`<!DOCTYPE html><html lang="en-GB"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">${head}<title>${esc(title)} — The Go Up Method</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0a0a0d;color:#f2f0ea;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;line-height:1.6;min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:28px 18px}
.logo{font-weight:900;letter-spacing:.04em;font-size:15px;display:flex;align-items:center;gap:10px;color:#f2f0ea;text-decoration:none;margin-bottom:40px}
.logo svg{width:22px;height:22px}
.card{width:100%;max-width:420px;background:#14141a;border:1px solid #26262f;border-radius:18px;padding:30px 26px}
h1{font-size:26px;line-height:1.15;letter-spacing:-.02em;margin-bottom:10px}
p{margin-bottom:14px}.muted{color:#a3a1a8}.small{font-size:14px;margin-top:16px;margin-bottom:0}
a{color:#f4c34d}
form{display:flex;flex-direction:column;gap:14px;margin:18px 0 4px}
label{display:flex;flex-direction:column;gap:6px;font-size:14px;color:#a3a1a8}
input{background:#0a0a0d;border:1px solid #33333d;border-radius:10px;padding:13px 14px;color:#f2f0ea;font-size:16px}
input:focus{outline:2px solid #f4c34d;outline-offset:1px}
input[readonly]{color:#a3a1a8}
.btn{display:inline-block;text-align:center;background:#f4c34d;color:#16130a;font-weight:800;padding:14px 22px;border-radius:12px;border:0;font-size:16px;cursor:pointer;text-decoration:none;margin-top:4px}
.err{background:#2a1214;border:1px solid #5c2328;color:#ffb4b4;border-radius:10px;padding:10px 14px;font-size:14px;margin:10px 0}
</style></head><body>
<a class="logo" href="/"><svg viewBox="0 0 26 26"><path d="M3 22h5v-5h5v-5h5V7h5" stroke="#f4c34d" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>THE GO UP METHOD</a>
<div class="card">${inner}</div>
</body></html>`, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}
