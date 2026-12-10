// Survivor B website Worker (Cloudflare Workers + static assets + D1).
// Grown from the Perfect Hosts worker, with one big change: no shared passwords. Every person has their own
// account and role, signs in with a one-time email link, and every change is written to the audit log.
//
// Bindings: DB (D1 "survivor-b"), ASSETS (./public). Secrets: see wrangler.toml.
//
// Routes
//   /login, /login/verify, /login/bootstrap, /logout   sign-in by email link (bootstrap token for the first owner login)
//   /admin                                            the console (any signed-in role except none)
//   /api/hit, /api/event, /api/subscribe              public: cookieless stats, named events, newsletter
//   /api/*                                            signed-in, checked per permission on every route
//   /mcp                                              MCP server (Streamable HTTP, JSON responses), bearer token, read-only stats

import { STATS_TOOLS, runStatsTool } from './stats.js';

const enc = new TextEncoder();
const COOKIE = 'sb_session';
const SESSION_DAYS = 14;
const LINK_MINUTES = 20;
const INVITE_DAYS = 7;
const ROLES = ['admin', 'editor', 'marketing', 'press', 'reviewer'];
const EVENTS = ['wishlist_click', 'trailer_play', 'newsletter_signup', 'presskit_download', 'discord_click'];

const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra } });
const fail = (message, status = 400) => Object.assign(new Error(message), { status });
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const now = () => Date.now();
const day = (t = now()) => new Date(t).toISOString().slice(0, 10);
const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const randomToken = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const rid = p => p + '_' + randomToken(9);
async function sha(text) { return b64url(await crypto.subtle.digest('SHA-256', enc.encode(text))); }
// Secrets: a Worker secret of the same name wins; otherwise a random value is created once and kept in D1
// (settings 'secret:<name>', never returned by the API). Same idea as the Perfect Hosts KV session secret.
const secretCache = {};
async function secret(env, name) {
  if (env[name]) return env[name];
  if (secretCache[name]) return secretCache[name];
  const key = 'secret:' + name;
  let r = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  if (!r) {
    await env.DB.prepare('INSERT OR IGNORE INTO settings (key,value,updated_at) VALUES (?,?,?)').bind(key, randomToken(32), now()).run();
    r = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  }
  return (secretCache[name] = r.value);
}
const hashWith = async (env, kind, v) => sha(`${kind}|${await secret(env, 'SESSION_SECRET')}|${v}`);

export default {
  async fetch(request, env, ctx) {
    let res;
    try { res = await handle(request, env, ctx); }
    catch (e) { res = json({ error: e && e.status && e.message ? e.message : 'Server error.' }, (e && e.status) || 500); if (!e.status) console.error(e); }
    return secure(res, request);
  },
  async scheduled(_event, env) {
    const t = now();
    await env.DB.batch([
      env.DB.prepare('DELETE FROM stats_visitors WHERE day < ?').bind(day(t - 86400000)),
      env.DB.prepare('DELETE FROM sessions WHERE expires_at < ? OR revoked_at < ?').bind(t, t - 30 * 86400000),
      env.DB.prepare('DELETE FROM login_tokens WHERE expires_at < ?').bind(t - 86400000)
    ]);
  }
};

/* ---------------- routing ---------------- */
async function handle(request, env, ctx) {
  const url = new URL(request.url);
  const p = url.pathname.replace(/\/{2,}/g, '/');
  if (/[\u0000-\u001f\\]/.test(decodeURIComponentSafe(p))) return new Response('Bad request', { status: 400 });

  if (p === '/mcp') return mcp(request, env, ctx);
  if (p === '/login') return loginPage(request, env, url);
  if (p === '/login/verify') return verifyLink(request, env, url);
  if (p === '/login/bootstrap') return bootstrap(request, env, url);
  if (p === '/logout') return logout(request, env, url);
  if (p === '/api/hit') return hit(request, env, url);
  if (p === '/api/event') return event(request, env, url);
  if (p === '/api/subscribe') return subscribe(request, env, url);
  if (PUBLIC_FILES.test(p)) return env.ASSETS.fetch(request);

  const me = await currentUser(request, env);
  if (p === '/api' || p.startsWith('/api/')) {
    if (!me) return json({ error: 'Your session has ended. Sign in again.' }, 401);
    return api(request, env, url, me, ctx);
  }
  const lower = p.toLowerCase();
  if (lower === '/admin' || lower.startsWith('/admin')) {
    if (!me) return redirect('/login?next=/admin');
    if (!me.perms.size) return new Response('No access.', { status: 403 });
    return env.ASSETS.fetch(new Request(new URL('/admin', url), { headers: request.headers }));
  }
  if (lower.endsWith('.html') && lower !== '/index.html') return new Response('Not found', { status: 404 });

  const open = (await setting(env, 'site_public')) === 'true';
  if (!open && !(me && me.perms.has('preview:view'))) {
    if (request.method === 'GET' && (request.headers.get('Accept') || '').includes('text/html')) return redirect('/login?next=' + encodeURIComponent(p + url.search));
    return new Response('Sign in required.', { status: 401, headers: { 'Cache-Control': 'no-store' } });
  }
  const res = await env.ASSETS.fetch(request);
  return open ? res : privately(res);
}
const PUBLIC_FILES = /^\/(favicon\.ico|apple-touch-icon\.png|site\.webmanifest|robots\.txt|img\/(logo-dark\.png|mirebound-white\.svg|share-locked\.jpg)|fonts\/[a-z0-9-]+\.(woff2|css))$/;
function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch (e) { return '\u0000'; } }

/* ---------------- security headers ---------------- */
const CSP = "default-src 'self'; img-src 'self' data:; media-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'";
function secure(res, request) {
  if (res.status === 101) return res;
  const r = new Response(res.body, res), h = r.headers;
  h.set('X-Content-Type-Options', 'nosniff');
  h.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  h.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  if (!h.has('X-Frame-Options')) h.set('X-Frame-Options', 'SAMEORIGIN');
  if (new URL(request.url).protocol === 'https:') h.set('Strict-Transport-Security', 'max-age=31536000');
  if (/text\/html/i.test(h.get('Content-Type') || '') && !h.has('Content-Security-Policy')) h.set('Content-Security-Policy', CSP);
  return r;
}
function privately(res) {
  const r = new Response(res.body, res);
  r.headers.set('X-Robots-Tag', 'noindex, nofollow');
  r.headers.set('Cache-Control', 'private, no-cache');
  return r;
}
function sameOrigin(request, url) {
  const o = request.headers.get('Origin');
  if (o && o !== 'null') { try { return new URL(o).host === url.host; } catch (e) { return false; } }
  const sfs = request.headers.get('Sec-Fetch-Site');
  return sfs ? sfs === 'same-origin' : false;
}
function redirect(to, setCookie) {
  const h = new Headers({ Location: to, 'Cache-Control': 'no-store' });
  if (setCookie) h.append('Set-Cookie', setCookie);
  return new Response(null, { status: 303, headers: h });
}
const safeNext = n => typeof n === 'string' && /^\/(?!\/)[^\\\s]*$/.test(n) && !n.startsWith('/login') ? n : '/admin';
function cookie(request, name) {
  const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}

/* ---------------- settings, audit ---------------- */
async function setting(env, key) {
  const r = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  return r ? r.value : null;
}
function audit(env, userId, action, target = null, detail = null) {
  return env.DB.prepare('INSERT INTO audit_log (at,user_id,action,target,detail) VALUES (?,?,?,?,?)')
    .bind(now(), userId, action, target, detail == null ? null : (typeof detail === 'string' ? detail : JSON.stringify(detail)).slice(0, 2000));
}

/* ---------------- sessions ---------------- */
async function currentUser(request, env) {
  const host = new URL(request.url).hostname;
  if (env.DEV_ALLOW_ALL === 'true' && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(host)) {
    const u = await env.DB.prepare("SELECT * FROM users WHERE is_owner = 1 LIMIT 1").first();
    return u ? withPerms(env, u, null) : null;
  }
  const raw = cookie(request, COOKIE);
  if (!raw || raw.length < 20) return null;
  const idHash = await hashWith(env, 'session', raw);
  const u = await env.DB.prepare(
    `SELECT u.*, s.id_hash AS sid FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.id_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND u.status = 'active'`).bind(idHash, now()).first();
  if (!u) return null;
  if (!u.last_seen_at || now() - u.last_seen_at > 300000) await env.DB.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').bind(now(), u.id).run();
  return withPerms(env, u, u.sid);
}
async function withPerms(env, u, sid) {
  const { results } = await env.DB.prepare('SELECT perm FROM permissions WHERE role_id = ?').bind(u.role_id).all();
  return { id: u.id, email: u.email, name: u.name, role: u.role_id, owner: !!u.is_owner, sid, perms: new Set(results.map(r => r.perm)) };
}
async function startSession(request, env, userId) {
  const raw = randomToken(32);
  await env.DB.prepare('INSERT INTO sessions (id_hash,user_id,created_at,expires_at,ua) VALUES (?,?,?,?,?)')
    .bind(await hashWith(env, 'session', raw), userId, now(), now() + SESSION_DAYS * 86400000, (request.headers.get('User-Agent') || '').slice(0, 200)).run();
  return `${COOKIE}=${raw}; Path=/; Max-Age=${SESSION_DAYS * 86400}; HttpOnly; Secure; SameSite=Lax`;
}
const clearCookie = `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

async function logout(request, env, url) {
  if (request.method !== 'POST' || !sameOrigin(request, url)) return redirect('/login');
  const me = await currentUser(request, env);
  if (me && me.sid) await env.DB.batch([
    env.DB.prepare('UPDATE sessions SET revoked_at = ? WHERE id_hash = ?').bind(now(), me.sid),
    audit(env, me.id, 'auth.signout')
  ]);
  return redirect('/login', clearCookie);
}

/* ---------------- sign-in by email link ---------------- */
async function loginPage(request, env, url) {
  const next = safeNext(url.searchParams.get('next'));
  if (request.method === 'GET') {
    if (await currentUser(request, env)) return redirect(next);
    return page('Sign in', `<form method="post"><input type="hidden" name="next" value="${esc(next)}">
      <label>Work email<input type="email" name="email" required autocomplete="email" autofocus></label>
      <button>Send sign-in link</button></form><p class="fine">Only people with an account can sign in. Ask an Admin for an invite.</p>`);
  }
  if (request.method !== 'POST' || !sameOrigin(request, url)) return new Response('Refused.', { status: 403 });
  const form = await request.formData();
  const email = String(form.get('email') || '').trim().toLowerCase().slice(0, 254);
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  // throttle: at most 5 links per address per 15 minutes (counted in the audit log, which we keep anyway)
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'auth.link_requested' AND target = ? AND at > ?").bind(email, now() - 900000).first();
  const u = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) ? await env.DB.prepare("SELECT * FROM users WHERE email = ? AND status IN ('active','invited')").bind(email).first() : null;
  if (u && recent.n < 5) {
    const link = await makeLink(env, url, u.id, 'signin', LINK_MINUTES * 60000, next);
    await audit(env, u.id, 'auth.link_requested', email, { ip_country: request.cf && request.cf.country }).run();
    const sent = await sendMail(env, u.email, 'Your Survivor B sign-in link',
      `Sign in to the Survivor B site console:\n\n${link}\n\nThe link works once and expires in ${LINK_MINUTES} minutes. If you did not ask for it, ignore this email.`);
    if (!sent && env.DEV_ALLOW_ALL === 'true') return page('Sign in', `<p>Email is not set up. Development link:</p><p><a href="${esc(link)}">${esc(link)}</a></p>`);
  }
  await new Promise(r => setTimeout(r, 300));
  // same answer whether or not the address has an account
  return page('Check your email', `<p>If <b>${esc(email)}</b> has an account, a sign-in link is on its way. It works once and expires in ${LINK_MINUTES} minutes.</p>`);
}
async function makeLink(env, url, userId, purpose, ttl, next = '/admin') {
  const raw = randomToken(32);
  await env.DB.prepare('INSERT INTO login_tokens (token_hash,user_id,purpose,expires_at) VALUES (?,?,?,?)')
    .bind(await hashWith(env, 'link', raw), userId, purpose, now() + ttl).run();
  return `${url.origin}/login/verify?t=${raw}&next=${encodeURIComponent(next)}`;
}
// GET shows a button; only the POST uses the link. Mail scanners that open links can't burn it.
async function verifyLink(request, env, url) {
  const t = url.searchParams.get('t') || '';
  const next = safeNext(url.searchParams.get('next'));
  if (request.method === 'GET') return page('Sign in', `<form method="post"><button>Continue to the console</button></form>`);
  if (request.method !== 'POST' || !sameOrigin(request, url)) return new Response('Refused.', { status: 403 });
  const th = await hashWith(env, 'link', t);
  const tok = await env.DB.prepare('SELECT * FROM login_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?').bind(th, now()).first();
  if (!tok) return page('Link expired', `<p>This link has expired or was already used.</p><p><a href="/login">Get a new link</a></p>`, 400);
  const u = await env.DB.prepare("SELECT * FROM users WHERE id = ? AND status IN ('active','invited')").bind(tok.user_id).first();
  if (!u) return page('No access', '<p>This account is disabled.</p>', 403);
  await env.DB.batch([
    env.DB.prepare('UPDATE login_tokens SET used_at = ? WHERE token_hash = ?').bind(now(), th),
    env.DB.prepare("UPDATE users SET status = 'active', last_seen_at = ? WHERE id = ?").bind(now(), u.id),
    audit(env, u.id, u.status === 'invited' ? 'auth.invite_accepted' : 'auth.signin', u.email)
  ]);
  return redirect(next, await startSession(request, env, u.id));
}
// First owner sign-in before email sending is set up. Works only while BOOTSTRAP_TOKEN is set; remove it afterwards.
async function bootstrap(request, env, url) {
  if (!env.BOOTSTRAP_TOKEN) return new Response('Not found', { status: 404 });
  const given = url.searchParams.get('token') || '';
  if (request.method === 'GET') return page('Owner sign-in', `<form method="post"><button>Sign in as owner</button></form>`);
  if (request.method !== 'POST' || !sameOrigin(request, url)) return new Response('Refused.', { status: 403 });
  if ((await sha(given)) !== (await sha(env.BOOTSTRAP_TOKEN))) return new Response('Refused.', { status: 403 });
  const u = await env.DB.prepare('SELECT * FROM users WHERE is_owner = 1 LIMIT 1').first();
  if (!u) return new Response('No owner.', { status: 500 });
  await audit(env, u.id, 'auth.bootstrap_signin', u.email).run();
  return redirect('/admin', await startSession(request, env, u.id));
}
async function sendMail(env, to, subject, text) {
  if (!env.RESEND_API_KEY) return false;
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST', headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text })
  });
  return r.ok;
}
function page(title, body, status = 200) {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>${esc(title)} · Survivor B</title><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0c0a;color:#e8e4d8;font:16px/1.5 Inter,system-ui,sans-serif}
main{width:min(420px,90vw)}img{width:180px;margin-bottom:28px}h1{font:600 22px/1.2 system-ui;margin:0 0 18px;letter-spacing:.02em}
label{display:block;font-size:13px;color:#a7a291}input{display:block;width:100%;box-sizing:border-box;margin:6px 0 16px;padding:12px;background:#16170f;border:1px solid #3a3a2c;color:inherit;font:inherit}
button{padding:12px 18px;background:#c9a24a;color:#111;border:0;font-weight:600;cursor:pointer}a{color:#c9a24a}.fine{font-size:13px;color:#8a8574}
</style></head><body><main><img src="/img/logo-dark.png" alt="Survivor B"><h1>${esc(title)}</h1>${body}</main></body></html>`,
    { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' } });
}

/* ---------------- admin API ---------------- */
async function api(request, env, url, me, ctx) {
  const path = url.pathname.slice('/api/'.length).replace(/\/+$/, '');
  const m = request.method;
  if (m !== 'GET' && !sameOrigin(request, url)) return json({ error: 'Cross-site request refused.' }, 403);
  const need = perm => { if (!me.perms.has(perm)) throw fail('Your role does not allow this.', 403); };
  const body = async () => { try { return await request.json(); } catch (e) { throw fail('Invalid request.'); } };
  let r;

  if (path === 'me' && m === 'GET') return json({ id: me.id, email: me.email, name: me.name, role: me.role, owner: me.owner, perms: [...me.perms] });

  // users and roles
  if (path === 'roles' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT r.id, r.label, r.rank, GROUP_CONCAT(p.perm) AS perms FROM roles r LEFT JOIN permissions p ON p.role_id = r.id GROUP BY r.id ORDER BY r.rank DESC').all();
    return json(results.map(x => ({ ...x, perms: x.perms ? x.perms.split(',') : [] })));
  }
  if (path === 'users' && m === 'GET') {
    need('users:manage');
    const { results } = await env.DB.prepare('SELECT id,email,name,role_id AS role,is_owner AS owner,status,created_at,last_seen_at FROM users ORDER BY is_owner DESC, created_at').all();
    return json(results);
  }
  if (path === 'users' && m === 'POST') {
    need('users:manage');
    const b = await body();
    const email = String(b.email || '').trim().toLowerCase(), name = String(b.name || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 80);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw fail('Enter a valid email address.');
    if (!ROLES.includes(b.role)) throw fail('Unknown role.');
    if (await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first()) throw fail('This person already has an account.', 409);
    const id = rid('u');
    await env.DB.batch([
      env.DB.prepare("INSERT INTO users (id,email,name,role_id,status,invited_by,created_at) VALUES (?,?,?,?, 'invited', ?, ?)").bind(id, email, name || email, b.role, me.id, now()),
      audit(env, me.id, 'user.invite', id, { email, role: b.role })
    ]);
    const link = await makeLink(env, url, id, 'invite', INVITE_DAYS * 86400000);
    const sent = await sendMail(env, email, 'You are invited to the Survivor B site console',
      `${me.name} invited you to the Survivor B site console as ${b.role}.\n\nAccept and sign in:\n${link}\n\nThe link works once and expires in ${INVITE_DAYS} days.`);
    return json({ id, sent, link: sent ? undefined : link }, 201);
  }
  if ((r = path.match(/^users\/(u_[\w-]+)$/))) {
    need('users:manage');
    const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(r[1]).first();
    if (!target) throw fail('Not found.', 404);
    if (target.is_owner) throw fail('The owner account can only be changed in the database.', 403);
    if (m === 'PATCH') {
      const b = await body(), sets = [], vals = [], changed = {};
      if (b.role !== undefined) { if (!ROLES.includes(b.role)) throw fail('Unknown role.'); sets.push('role_id = ?'); vals.push(b.role); changed.role = [target.role_id, b.role]; }
      if (b.status !== undefined) { if (!['active', 'disabled'].includes(b.status)) throw fail('Unknown status.'); sets.push('status = ?'); vals.push(b.status); changed.status = [target.status, b.status]; }
      if (b.name !== undefined) { sets.push('name = ?'); vals.push(String(b.name).replace(/[\u0000-\u001f<>]/g, '').slice(0, 80)); }
      if (!sets.length) throw fail('Nothing to change.');
      const ops = [env.DB.prepare(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`).bind(...vals, target.id), audit(env, me.id, 'user.update', target.id, changed)];
      if (changed.status && b.status === 'disabled' || changed.role) ops.push(env.DB.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now(), target.id));
      await env.DB.batch(ops);
      return json({ ok: true });
    }
    if (m === 'DELETE') {
      await env.DB.batch([
        env.DB.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ?').bind(now(), target.id),
        env.DB.prepare('UPDATE mcp_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now(), target.id),
        env.DB.prepare("UPDATE users SET status = 'disabled' WHERE id = ?").bind(target.id),
        audit(env, me.id, 'user.remove', target.id, { email: target.email })
      ]);
      return json({ ok: true });
    }
  }
  if (path === 'sessions' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT created_at, expires_at, ua, id_hash = ? AS current FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC').bind(me.sid, me.id, now()).all();
    return json(results);
  }
  if (path === 'sessions' && m === 'DELETE') { // sign out everywhere else
    await env.DB.batch([env.DB.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id_hash != ? AND revoked_at IS NULL').bind(now(), me.id, me.sid || ''), audit(env, me.id, 'auth.signout_others')]);
    return json({ ok: true });
  }

  // audit log
  if (path === 'audit' && m === 'GET') {
    need('audit:read');
    const before = +url.searchParams.get('before') || 9e15;
    const { results } = await env.DB.prepare('SELECT a.id, a.at, a.action, a.target, a.detail, u.name AS who FROM audit_log a LEFT JOIN users u ON u.id = a.user_id WHERE a.id < ? ORDER BY a.id DESC LIMIT 100').bind(before).all();
    return json(results);
  }

  // site state
  if (path === 'settings' && m === 'GET') {
    const { results } = await env.DB.prepare("SELECT key, value, updated_at FROM settings WHERE key NOT LIKE 'secret:%'").all();
    return json(Object.fromEntries(results.map(x => [x.key, x.value])));
  }
  if (path === 'settings' && m === 'PUT') {
    need('site:state');
    const b = await body(), ops = [];
    const allowed = { site_public: v => ['true', 'false'].includes(v), phase: v => ['teaser', 'reveal', 'demo', 'launch'].includes(v) };
    for (const [k, v] of Object.entries(b)) {
      if (!allowed[k] || !allowed[k](String(v))) throw fail('Invalid setting: ' + k);
      ops.push(env.DB.prepare('INSERT INTO settings (key,value,updated_at,updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by').bind(k, String(v), now(), me.id));
    }
    ops.push(audit(env, me.id, 'site.settings', null, b));
    await env.DB.batch(ops);
    return json({ ok: true });
  }

  // content: draft, publish, history (same model as Perfect Hosts, stored in D1)
  if (path === 'draft' && m === 'GET') { need('content:edit'); return json(await content(env, 'draft')); }
  if (path === 'draft' && m === 'PUT') {
    need('content:edit');
    const text = await request.text();
    if (text.length > 2_000_000) throw fail('Content too large.', 413);
    try { JSON.parse(text); } catch (e) { throw fail('Invalid content.'); }
    await putContent(env, 'draft', text, me.id);
    return json({ ok: true });
  }
  if (path === 'published' && m === 'GET') return json(await content(env, 'published'));
  if (path === 'publish' && m === 'POST') {
    need('content:publish');
    const d = await env.DB.prepare("SELECT body FROM content WHERE key = 'draft'").first();
    if (!d) throw fail('Nothing to publish.');
    const t = now();
    await env.DB.batch([
      env.DB.prepare("INSERT INTO content (key,body,updated_at,updated_by) VALUES ('published',?,?,?) ON CONFLICT(key) DO UPDATE SET body=excluded.body, updated_at=excluded.updated_at, updated_by=excluded.updated_by").bind(d.body, t, me.id),
      env.DB.prepare('INSERT INTO content (key,body,updated_at,updated_by) VALUES (?,?,?,?)').bind('history:' + t, d.body, t, me.id),
      env.DB.prepare("DELETE FROM content WHERE key LIKE 'history:%' AND key NOT IN (SELECT key FROM content WHERE key LIKE 'history:%' ORDER BY updated_at DESC LIMIT 40)"),
      audit(env, me.id, 'content.publish', 'history:' + t)
    ]);
    return json({ ok: true, version: t });
  }
  if (path === 'history' && m === 'GET') {
    need('content:edit');
    const { results } = await env.DB.prepare("SELECT c.key, c.updated_at, u.name AS who FROM content c LEFT JOIN users u ON u.id = c.updated_by WHERE c.key LIKE 'history:%' ORDER BY c.updated_at DESC").all();
    return json(results);
  }

  // statistics (same functions the MCP server uses)
  if ((r = path.match(/^stats\/([a-z_]+)$/)) && m === 'GET') {
    need('stats:read');
    const args = Object.fromEntries(url.searchParams);
    return json(await runStatsTool(env, r[1], args));
  }

  // MCP tokens: each person manages their own; Admins see everyone's
  if (path === 'mcp-tokens' && m === 'GET') {
    need('stats:read');
    const all = me.perms.has('users:manage');
    const { results } = await env.DB.prepare(`SELECT t.id, t.label, t.scope, t.created_at, t.last_used_at, t.revoked_at, u.name AS owner FROM mcp_tokens t JOIN users u ON u.id = t.user_id ${all ? '' : 'WHERE t.user_id = ?'} ORDER BY t.created_at DESC`).bind(...(all ? [] : [me.id])).all();
    return json(results);
  }
  if (path === 'mcp-tokens' && m === 'POST') {
    need('mcp:manage');
    const b = await body();
    const label = String(b.label || 'MCP client').replace(/[\u0000-\u001f<>]/g, '').slice(0, 60);
    const raw = 'sbm_' + randomToken(32), id = rid('t');
    await env.DB.batch([
      env.DB.prepare("INSERT INTO mcp_tokens (id,user_id,label,token_hash,scope,created_at) VALUES (?,?,?,?, 'stats:read', ?)").bind(id, me.id, label, await hashWith(env, 'mcp', raw), now()),
      audit(env, me.id, 'mcp.token_create', id, { label })
    ]);
    return json({ id, token: raw, note: 'Shown once. Store it in your MCP client now.' }, 201);
  }
  if ((r = path.match(/^mcp-tokens\/(t_[\w-]+)$/)) && m === 'DELETE') {
    const t = await env.DB.prepare('SELECT * FROM mcp_tokens WHERE id = ?').bind(r[1]).first();
    if (!t) throw fail('Not found.', 404);
    if (t.user_id !== me.id) need('users:manage');
    await env.DB.batch([env.DB.prepare('UPDATE mcp_tokens SET revoked_at = ? WHERE id = ?').bind(now(), t.id), audit(env, me.id, 'mcp.token_revoke', t.id)]);
    return json({ ok: true });
  }
  return json({ error: 'Not found.' }, 404);
}
async function content(env, key) {
  const r = await env.DB.prepare('SELECT body FROM content WHERE key = ?').bind(key).first();
  return r ? JSON.parse(r.body) : null;
}
function putContent(env, key, body, userId) {
  return env.DB.prepare('INSERT INTO content (key,body,updated_at,updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET body=excluded.body, updated_at=excluded.updated_at, updated_by=excluded.updated_by').bind(key, body, now(), userId).run();
}

/* ---------------- cookieless statistics ----------------
   No cookies, no IP stored. A visitor is a daily hash of (secret, day, IP, user agent); hashes are deleted after
   two days, so nobody can be followed across days. Page views are counted per page, referrer host, country,
   utm_campaign and device class; "visitors" per dimension counts the first page of each visitor's day. */
async function hit(request, env, url) {
  if (request.method !== 'POST') return new Response(null, { status: 405 });
  if (!sameOrigin(request, url)) return new Response(null, { status: 204 });
  const ua = request.headers.get('User-Agent') || '';
  if (/bot|crawl|spider|preview|headless|lighthouse/i.test(ua)) return new Response(null, { status: 204 });
  let b = {}; try { b = await request.json(); } catch (e) {}
  const d = day(), clip = (v, n) => String(v || '').slice(0, n);
  const page = clip(b.p, 120).replace(/[?#].*$/, '') || '/';
  let ref = '';
  try { const h = new URL(b.r).hostname.replace(/^www\./, ''); if (h && h !== url.hostname) ref = h; } catch (e) {}
  const country = (request.cf && request.cf.country) || 'XX';
  const campaign = clip(b.c, 80).toLowerCase().replace(/[^a-z0-9_.-]/g, '');
  const device = /mobile|iphone|android/i.test(ua) ? 'mobile' : /ipad|tablet/i.test(ua) ? 'tablet' : 'desktop';
  const vhash = await sha(`${await secret(env, 'STATS_SECRET')}|${d}|${request.headers.get('CF-Connecting-IP') || ''}|${ua}`);
  const first = await env.DB.prepare('INSERT OR IGNORE INTO stats_visitors (day,vhash) VALUES (?,?)').bind(d, vhash).run();
  const v = first.meta.changes ? 1 : 0;
  const dims = [['total', 'all'], ['page', page], ['country', country], ['device', device]];
  if (ref) dims.push(['referrer', ref]); else if (v) dims.push(['referrer', '(direct)']);
  if (campaign) dims.push(['campaign', campaign]);
  await env.DB.batch(dims.map(([dim, value]) => env.DB.prepare(
    'INSERT INTO stats_daily (day,dim,value,views,visitors) VALUES (?,?,?,1,?) ON CONFLICT(day,dim,value) DO UPDATE SET views = views + 1, visitors = visitors + excluded.visitors').bind(d, dim, value, v)));
  return new Response(null, { status: 204 });
}
async function event(request, env, url) {
  if (request.method !== 'POST' || !sameOrigin(request, url)) return new Response(null, { status: 204 });
  let b = {}; try { b = await request.json(); } catch (e) {}
  if (!EVENTS.includes(b.name)) return new Response(null, { status: 204 });
  await env.DB.prepare('INSERT INTO events_daily (day,name,count) VALUES (?,?,1) ON CONFLICT(day,name) DO UPDATE SET count = count + 1').bind(day(), b.name).run();
  return new Response(null, { status: 204 });
}

/* ---------------- newsletter (ported from Perfect Hosts: consent version, 16+, honeypot) ---------------- */
async function subscribe(request, env, url) {
  if (request.method !== 'POST') return json({ error: 'Method not allowed.' }, 405);
  if (!sameOrigin(request, url)) return json({ error: 'Cross-site request refused.' }, 403);
  if (!env.MAILERLITE_TOKEN) return json({ error: 'Email signup is not connected yet.' }, 503);
  let b; try { b = await request.json(); } catch (e) { return json({ error: 'Invalid request.' }, 400); }
  if (b.company) return json({ status: 'unconfirmed' });
  const email = String(b.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) return json({ error: 'Please enter a valid email address.' }, 400);
  if (b.consent !== true || b.age16 !== true) return json({ error: 'Consent and the age confirmation are required.' }, 400);
  const clip = (v, n = 255) => String(v == null ? '' : v).slice(0, n);
  const fields = { signup_source: clip(b.source || 'website', 60), consent_version: clip(b.consentVersion, 40), consent_text: clip(b.consentText) };
  for (const k of ['utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term']) if (b.utm && b.utm[k]) fields[k] = clip(b.utm[k], 120);
  const payload = { email, fields, subscribed_at: new Date().toISOString().slice(0, 19).replace('T', ' ') };
  if (env.MAILERLITE_GROUP_ID) payload.groups = [String(env.MAILERLITE_GROUP_ID)];
  let r;
  try {
    r = await fetch('https://connect.mailerlite.com/api/subscribers', { method: 'POST', headers: { Authorization: 'Bearer ' + env.MAILERLITE_TOKEN, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(payload) });
  } catch (e) { return json({ error: 'The email service is unavailable. Please try again later.' }, 502); }
  if (r.status === 200 || r.status === 201) {
    await env.DB.prepare("INSERT INTO events_daily (day,name,count) VALUES (?, 'newsletter_signup', 1) ON CONFLICT(day,name) DO UPDATE SET count = count + 1").bind(day()).run();
    let d = {}; try { d = await r.json(); } catch (e) {}
    return json({ status: d && d.data && d.data.status === 'active' ? 'active' : 'unconfirmed' });
  }
  if (r.status === 422) return json({ error: 'This address cannot be added. If you unsubscribed earlier, contact us to rejoin.' }, 422);
  return json({ error: 'The email service is unavailable. Please try again later.' }, 502);
}

/* ---------------- MCP server ----------------
   Streamable HTTP transport, JSON responses only (no SSE stream), stateless. Each request carries
   Authorization: Bearer sbm_... ; the token's owner must still be active and hold stats:read. */
const MCP_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
async function mcp(request, env, ctx) {
  const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id', 'Access-Control-Allow-Methods': 'POST, OPTIONS' };
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
  if (request.method === 'GET') return new Response('Method not allowed', { status: 405, headers: { ...cors, Allow: 'POST' } });
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: cors });
  const auth = (request.headers.get('Authorization') || '').match(/^Bearer\s+(sbm_[A-Za-z0-9_-]{20,})$/);
  if (!auth) return json({ error: 'Missing token.' }, 401, { ...cors, 'WWW-Authenticate': 'Bearer' });
  const tok = await env.DB.prepare(
    `SELECT t.id, t.user_id, t.last_used_at FROM mcp_tokens t JOIN users u ON u.id = t.user_id JOIN permissions p ON p.role_id = u.role_id AND p.perm = 'stats:read'
     WHERE t.token_hash = ? AND t.revoked_at IS NULL AND u.status = 'active'`).bind(await hashWith(env, 'mcp', auth[1])).first();
  if (!tok) return json({ error: 'Invalid or revoked token.' }, 401, { ...cors, 'WWW-Authenticate': 'Bearer' });
  if (!tok.last_used_at || now() - tok.last_used_at > 600000) ctx.waitUntil(env.DB.prepare('UPDATE mcp_tokens SET last_used_at = ? WHERE id = ?').bind(now(), tok.id).run());

  let msg; try { msg = await request.json(); } catch (e) { return json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400, cors); }
  const batch = Array.isArray(msg), list = batch ? msg : [msg], out = [];
  for (const m of list) {
    const res = await mcpOne(env, m);
    if (res) out.push(res);
  }
  if (!out.length) return new Response(null, { status: 202, headers: cors });
  return json(batch ? out : out[0], 200, cors);
}
async function mcpOne(env, m) {
  if (!m || m.jsonrpc !== '2.0' || typeof m.method !== 'string') return { jsonrpc: '2.0', id: m && m.id || null, error: { code: -32600, message: 'Invalid request' } };
  const id = m.id, ok = result => ({ jsonrpc: '2.0', id, result }), err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  if (id === undefined) return null; // notification (e.g. notifications/initialized)
  switch (m.method) {
    case 'initialize': {
      const asked = m.params && m.params.protocolVersion;
      return ok({ protocolVersion: MCP_VERSIONS.includes(asked) ? asked : MCP_VERSIONS[0], capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'survivor-b-stats', version: '1.0.0' },
        instructions: 'Read-only website statistics for the Survivor B game site. Dates are UTC days (YYYY-MM-DD). Visitors are cookieless daily uniques.' });
    }
    case 'ping': return ok({});
    case 'tools/list': return ok({ tools: STATS_TOOLS });
    case 'tools/call': {
      const name = m.params && m.params.name, args = (m.params && m.params.arguments) || {};
      if (!STATS_TOOLS.find(t => t.name === name)) return err(-32602, 'Unknown tool: ' + name);
      try {
        const data = await runStatsTool(env, name, args);
        return ok({ content: [{ type: 'text', text: JSON.stringify(data, null, 1) }], structuredContent: data });
      } catch (e) { return ok({ isError: true, content: [{ type: 'text', text: e.message || 'Failed.' }] }); }
    }
    default: return err(-32601, 'Method not found');
  }
}
