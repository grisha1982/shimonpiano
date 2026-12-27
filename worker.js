// Shimon piano site: counts visits and clicks, and a private area opened with a passkey (fingerprint).
// The website files are in ./public. Only /api/* runs here.

const KINDS = new Set(['view', 'visitor', 'call', 'whatsapp']);
const DAY_MS = 86400000;
const SESSION_DAYS = 30;
const CHALLENGE_MS = 5 * 60 * 1000;
const enc = new TextEncoder();
const dec = new TextDecoder();
let schemaReady = false;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    try {
      await ensureSchema(env.DB);
      return await route(request, env, url);
    } catch (err) {
      console.error(err && err.stack || err);
      return json({ error: 'server' }, 500);
    }
  },
};

async function route(request, env, url) {
  const p = url.pathname;
  const m = request.method;
  if (m === 'POST' && !sameOrigin(request, url)) return json({ error: 'origin' }, 403);

  if (p === '/api/hit' && m === 'POST') return hit(request, env);
  if (p === '/api/auth/status' && m === 'GET') return status(request, env);
  if (p === '/api/auth/register/options' && m === 'POST') return registerOptions(request, env, url);
  if (p === '/api/auth/register/verify' && m === 'POST') return registerVerify(request, env, url);
  if (p === '/api/auth/login/options' && m === 'POST') return loginOptions(request, env, url);
  if (p === '/api/auth/login/verify' && m === 'POST') return loginVerify(request, env, url);
  if (p === '/api/auth/logout' && m === 'POST') return logout(request, env);
  if (p === '/api/auth/password' && m === 'POST') return passwordLogin(request, env);
  if (p === '/api/admin/stats' && m === 'GET') return stats(request, env);
  if (p === '/api/admin/reset' && m === 'POST') return resetCounts(request, env);
  return json({ error: 'not found' }, 404);
}

// ---------- counting ----------

const SOURCES = new Set(['google', 'whatsapp', 'facebook', 'instagram', 'direct', 'other']);

async function hit(request, env) {
  const body = await readJson(request, 400);
  const kinds = Array.isArray(body && body.k) ? body.k.filter((k) => KINDS.has(k)).slice(0, 2) : [];
  if (!kinds.length) return json({ ok: false }, 400);
  const now = Date.now();
  const day = israelDay(now);
  const up = 'INSERT INTO counts (day, kind, n) VALUES (?, ?, 1) ON CONFLICT(day, kind) DO UPDATE SET n = n + 1';
  // Visits from Israel are also counted under the same names with _il, so the private area can show Israel only.
  // Israel = Cloudflare says IL, or the visitor's own device clock is set to Israel time.
  // The second check catches Israeli visitors whose network is placed abroad (VPN, relay, some mobile networks).
  const tz = typeof body.tz === 'string' ? body.tz : '';
  const il = (request.cf || {}).country === 'IL' || tz === 'Asia/Jerusalem' || tz === 'Asia/Tel_Aviv';
  const stmts = [];
  kinds.forEach((k) => {
    stmts.push(env.DB.prepare(up).bind(day, k));
    if (il) stmts.push(env.DB.prepare(up).bind(day, k + '_il'));
  });
  // General details for the first visit of a device each day. Only totals are kept: no IP address, no visit-by-visit log.
  if (kinds.includes('visitor')) {
    const cf = request.cf || {};
    const place = il && cf.country && cf.country !== 'IL' ? 'ישראל, עיר לא ידועה' : (cf.country && cf.country !== 'IL' ? (cf.city ? cf.city + ', ' : '') + cf.country : (cf.city || cf.region || 'לא ידוע'));
    const ua = request.headers.get('user-agent') || '';
    const device = /iPad|Tablet/i.test(ua) ? 'tablet' : (/Mobi|Android|iPhone/i.test(ua) ? 'phone' : 'computer');
    const src = SOURCES.has(body.src) ? body.src : 'other';
    const hour = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Jerusalem', hour: '2-digit', hourCycle: 'h23' }).format(new Date(now));
    const dup = 'INSERT INTO dims (day, dim, value, n) VALUES (?, ?, ?, 1) ON CONFLICT(day, dim, value) DO UPDATE SET n = n + 1';
    const details = [['place', String(place).slice(0, 60)], ['device', device], ['source', src], ['hour', hour]];
    details.forEach(([dim, value]) => {
      stmts.push(env.DB.prepare(dup).bind(day, dim, value));
      if (il) stmts.push(env.DB.prepare(dup).bind(day, dim + '_il', value));
    });
  }
  await env.DB.batch(stmts);
  return json({ ok: true });
}

async function stats(request, env) {
  if (!(await sessionOk(request, env))) return json({ error: 'login' }, 401);
  const now = Date.now();
  const since = israelDay(now - 59 * DAY_MS);
  const rows = (await env.DB.prepare('SELECT day, kind, n FROM counts WHERE day >= ? ORDER BY day DESC').bind(since).all()).results;
  const totals = (await env.DB.prepare('SELECT kind, SUM(n) AS n, MIN(day) AS first FROM counts WHERE kind IN (\'view\',\'visitor\',\'call\',\'whatsapp\',\'view_il\',\'visitor_il\',\'call_il\',\'whatsapp_il\') GROUP BY kind').all()).results;
  const dims = (await env.DB.prepare('SELECT dim, value, SUM(n) AS n FROM dims WHERE day >= ? GROUP BY dim, value ORDER BY n DESC').bind(israelDay(now - 29 * DAY_MS)).all()).results;
  return json({ today: israelDay(now), rows, totals, dims });
}

// Wipes the visit and click counts (and their details). Sign-in safety counters are kept.
async function resetCounts(request, env) {
  if (!(await sessionOk(request, env))) return json({ error: 'login' }, 401);
  const body = await readJson(request, 400);
  if (!body || body.confirm !== 'reset') return json({ ok: false }, 400);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM counts WHERE kind IN ('view','visitor','call','whatsapp','view_il','visitor_il','call_il','whatsapp_il')"),
    env.DB.prepare('DELETE FROM dims'),
  ]);
  return json({ ok: true });
}

// ---------- passkeys ----------

async function status(request, env) {
  const c = await env.DB.prepare('SELECT COUNT(*) AS n FROM creds').first();
  return json({ loggedIn: await sessionOk(request, env), hasCreds: (c && c.n) > 0, setupOpen: !!env.SETUP_CODE, passwordOpen: !!env.ADMIN_PASSWORD });
}

function rpIdFor(url) {
  const h = url.hostname;
  return (h === 'shimonpiano.com' || h.endsWith('.shimonpiano.com')) ? 'shimonpiano.com' : h;
}

async function setupCodeOk(env, code) {
  if (!env.SETUP_CODE || typeof code !== 'string') return false;
  const day = israelDay(Date.now());
  const fails = await env.DB.prepare('SELECT n FROM counts WHERE day = ? AND kind = \'setupfail\'').bind(day).first();
  if (fails && fails.n >= 20) return false;
  const a = await sha256(enc.encode(code.trim()));
  const b = await sha256(enc.encode(String(env.SETUP_CODE).trim()));
  if (equalBytes(a, b)) return true;
  await env.DB.prepare('INSERT INTO counts (day, kind, n) VALUES (?, \'setupfail\', 1) ON CONFLICT(day, kind) DO UPDATE SET n = n + 1').bind(day).run();
  await new Promise((r) => setTimeout(r, 800));
  return false;
}

async function newChallenge(env, kind) {
  const id = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare('DELETE FROM challenges WHERE created < ?').bind(Date.now() - CHALLENGE_MS).run();
  await env.DB.prepare('INSERT INTO challenges (id, challenge, kind, created) VALUES (?, ?, ?, ?)').bind(id, challenge, kind, Date.now()).run();
  return { id, challenge };
}

async function takeChallenge(env, id, kind) {
  if (typeof id !== 'string') return null;
  const row = await env.DB.prepare('SELECT challenge, kind, created FROM challenges WHERE id = ?').bind(id).first();
  if (!row) return null;
  await env.DB.prepare('DELETE FROM challenges WHERE id = ?').bind(id).run();
  if (row.kind !== kind || Date.now() - row.created > CHALLENGE_MS) return null;
  return row.challenge;
}

async function registerOptions(request, env, url) {
  const body = await readJson(request, 2000);
  if (!(await setupCodeOk(env, body && body.code))) return json({ error: 'code' }, 403);
  const ch = await newChallenge(env, 'reg');
  const existing = (await env.DB.prepare('SELECT id FROM creds').all()).results;
  return json({
    challengeId: ch.id,
    publicKey: {
      challenge: ch.challenge,
      rp: { name: 'אזור אישי – שמעון שלאונסקי', id: rpIdFor(url) },
      user: { id: b64u(enc.encode('owner')), name: 'owner', displayName: 'בעל האתר' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      attestation: 'none',
      timeout: 120000,
      excludeCredentials: existing.map((r) => ({ type: 'public-key', id: r.id })),
    },
  });
}

async function registerVerify(request, env, url) {
  const body = await readJson(request, 20000);
  if (!body || !(await setupCodeOk(env, body.code))) return json({ error: 'code' }, 403);
  const challenge = await takeChallenge(env, body.challengeId, 'reg');
  if (!challenge) return json({ error: 'challenge' }, 400);

  const cd = JSON.parse(dec.decode(unb64u(body.clientDataJSON)));
  if (cd.type !== 'webauthn.create' || cd.challenge !== challenge || cd.origin !== url.origin) return json({ error: 'client data' }, 400);

  const att = cborDecode(unb64u(body.attestationObject));
  const ad = parseAuthData(att.authData);
  if (!equalBytes(ad.rpIdHash, await sha256(enc.encode(rpIdFor(url))))) return json({ error: 'rp' }, 400);
  if (!(ad.flags & 0x01) || !(ad.flags & 0x04) || !ad.credId) return json({ error: 'flags' }, 400);
  const id = b64u(ad.credId);
  if (id !== body.id) return json({ error: 'id' }, 400);
  const key = coseToJwk(ad.cose);
  if (!key) return json({ error: 'key type' }, 400);

  const name = String(body.name || 'מכשיר').slice(0, 40);
  await env.DB.prepare('INSERT INTO creds (id, jwk, alg, name, created) VALUES (?, ?, ?, ?, ?)').bind(id, JSON.stringify(key.jwk), key.alg, name, Date.now()).run();
  return json({ ok: true }, 200, { 'set-cookie': await newSession(env) });
}

async function loginOptions(request, env, url) {
  const creds = (await env.DB.prepare('SELECT id FROM creds').all()).results;
  if (!creds.length) return json({ error: 'no creds' }, 404);
  const ch = await newChallenge(env, 'login');
  return json({
    challengeId: ch.id,
    publicKey: {
      challenge: ch.challenge,
      rpId: rpIdFor(url),
      userVerification: 'required',
      timeout: 120000,
      allowCredentials: creds.map((r) => ({ type: 'public-key', id: r.id })),
    },
  });
}

async function loginVerify(request, env, url) {
  const body = await readJson(request, 20000);
  if (!body) return json({ error: 'body' }, 400);
  const challenge = await takeChallenge(env, body.challengeId, 'login');
  if (!challenge) return json({ error: 'challenge' }, 400);
  const cred = await env.DB.prepare('SELECT jwk, alg FROM creds WHERE id = ?').bind(String(body.id)).first();
  if (!cred) return json({ error: 'unknown key' }, 403);

  const cdBytes = unb64u(body.clientDataJSON);
  const cd = JSON.parse(dec.decode(cdBytes));
  if (cd.type !== 'webauthn.get' || cd.challenge !== challenge || cd.origin !== url.origin) return json({ error: 'client data' }, 400);

  const authData = unb64u(body.authenticatorData);
  if (!equalBytes(authData.slice(0, 32), await sha256(enc.encode(rpIdFor(url))))) return json({ error: 'rp' }, 400);
  if (!(authData[32] & 0x01) || !(authData[32] & 0x04)) return json({ error: 'flags' }, 400);

  const signed = concat(authData, await sha256(cdBytes));
  const ok = await verifySig(JSON.parse(cred.jwk), cred.alg, unb64u(body.signature), signed);
  if (!ok) return json({ error: 'signature' }, 403);
  return json({ ok: true }, 200, { 'set-cookie': await newSession(env) });
}

// Password sign-in: checked against the Cloudflare secret ADMIN_PASSWORD. Wrong tries are limited per network and per day.
async function passwordLogin(request, env) {
  if (!env.ADMIN_PASSWORD) return json({ error: 'off' }, 403);
  const body = await readJson(request, 2000);
  const pw = body && typeof body.password === 'string' ? body.password : '';
  const day = israelDay(Date.now());
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  const ipKey = 'pwfail-' + b64u(await sha256(enc.encode(ip))).slice(0, 12);
  const fails = (await env.DB.prepare("SELECT kind, n FROM counts WHERE day = ? AND (kind = ? OR kind = 'pwfail-all')").bind(day, ipKey).all()).results;
  const mine = (fails.find((r) => r.kind === ipKey) || {}).n || 0;
  const all = (fails.find((r) => r.kind === 'pwfail-all') || {}).n || 0;
  // v16: the shared ceiling is high, so a stranger cannot lock the owner out for the day; each network still gets 8 tries.
  if (mine >= 8 || all >= 500) return json({ error: 'locked' }, 429);
  const a = await sha256(enc.encode(pw));
  const b = await sha256(enc.encode(String(env.ADMIN_PASSWORD)));
  if (pw && equalBytes(a, b)) return json({ ok: true }, 200, { 'set-cookie': await newSession(env) });
  const up = 'INSERT INTO counts (day, kind, n) VALUES (?, ?, 1) ON CONFLICT(day, kind) DO UPDATE SET n = n + 1';
  await env.DB.batch([env.DB.prepare(up).bind(day, ipKey), env.DB.prepare(up).bind(day, 'pwfail-all')]);
  await new Promise((r) => setTimeout(r, 1000));
  return json({ error: 'wrong', left: Math.max(0, 7 - mine) }, 403);
}

async function logout(request, env) {
  const t = cookie(request, '__Host-sid');
  if (t) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(await tokenHash(t)).run();
  return json({ ok: true }, 200, { 'set-cookie': '__Host-sid=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0' });
}

async function newSession(env) {
  const token = b64u(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(Date.now()).run();
  await env.DB.prepare('INSERT INTO sessions (token, expires) VALUES (?, ?)').bind(await tokenHash(token), Date.now() + SESSION_DAYS * DAY_MS).run();
  return `__Host-sid=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
}

async function sessionOk(request, env) {
  const t = cookie(request, '__Host-sid');
  if (!t) return false;
  const row = await env.DB.prepare('SELECT expires FROM sessions WHERE token = ?').bind(await tokenHash(t)).first();
  return !!row && row.expires > Date.now();
}

async function tokenHash(t) { return b64u(await sha256(enc.encode(t))); }

// ---------- WebAuthn helpers ----------

function parseAuthData(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const out = { rpIdHash: b.slice(0, 32), flags: b[32] };
  if (b[32] & 0x40) {
    const len = (b[53] << 8) | b[54];
    out.credId = b.slice(55, 55 + len);
    out.cose = cborDecode(b.slice(55 + len), true);
  }
  return out;
}

function coseToJwk(c) {
  if (!c) return null;
  const kty = c.get(1), alg = c.get(3);
  if (kty === 2 && alg === -7 && c.get(-1) === 1) {
    return { alg: -7, jwk: { kty: 'EC', crv: 'P-256', x: b64u(c.get(-2)), y: b64u(c.get(-3)), ext: true } };
  }
  if (kty === 3 && alg === -257) {
    return { alg: -257, jwk: { kty: 'RSA', n: b64u(c.get(-1)), e: b64u(c.get(-2)), alg: 'RS256', ext: true } };
  }
  return null;
}

async function verifySig(jwk, alg, sig, data) {
  if (alg === -7) {
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const raw = derToRaw(sig);
    if (!raw) return false;
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, data);
  }
  if (alg === -257) {
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data);
  }
  return false;
}

function derToRaw(der) {
  if (der[0] !== 0x30) return null;
  let i = 2;
  if (der[1] & 0x80) i = 2 + (der[1] & 0x7f);
  const parts = [];
  for (let k = 0; k < 2; k++) {
    if (der[i] !== 0x02) return null;
    const len = der[i + 1];
    let v = der.slice(i + 2, i + 2 + len);
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) return null;
    const p = new Uint8Array(32);
    p.set(v, 32 - v.length);
    parts.push(p);
    i += 2 + len;
  }
  return concat(parts[0], parts[1]);
}

// Minimal CBOR decoder: enough for attestation objects and COSE keys.
function cborDecode(bytes, keepIntKeys) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let pos = 0;
  function len(info) {
    if (info < 24) return info;
    if (info === 24) return b[pos++];
    if (info === 25) { const v = (b[pos] << 8) | b[pos + 1]; pos += 2; return v; }
    if (info === 26) { const v = ((b[pos] << 24) >>> 0) + (b[pos + 1] << 16) + (b[pos + 2] << 8) + b[pos + 3]; pos += 4; return v; }
    throw new Error('cbor length');
  }
  function item() {
    const ib = b[pos++];
    const major = ib >> 5, info = ib & 31;
    switch (major) {
      case 0: return len(info);
      case 1: return -1 - len(info);
      case 2: { const n = len(info); const v = b.slice(pos, pos + n); pos += n; return v; }
      case 3: { const n = len(info); const v = dec.decode(b.slice(pos, pos + n)); pos += n; return v; }
      case 4: { const n = len(info); const a = []; for (let i = 0; i < n; i++) a.push(item()); return a; }
      case 5: {
        const n = len(info);
        if (keepIntKeys) { const m = new Map(); for (let i = 0; i < n; i++) { const k = item(); m.set(k, item()); } return m; }
        const o = {}; for (let i = 0; i < n; i++) { const k = item(); o[k] = item(); } return o;
      }
      case 7: if (info === 20) return false; if (info === 21) return true; if (info === 22) return null; throw new Error('cbor simple');
      default: throw new Error('cbor type');
    }
  }
  return item();
}

// ---------- small helpers ----------

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS counts (day TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, kind))'),
    db.prepare('CREATE TABLE IF NOT EXISTS creds (id TEXT PRIMARY KEY, jwk TEXT NOT NULL, alg INTEGER NOT NULL, name TEXT, created INTEGER)'),
    db.prepare('CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, challenge TEXT NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS dims (day TEXT NOT NULL, dim TEXT NOT NULL, value TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, dim, value))'),
  ]);
  schemaReady = true;
}

function israelDay(ms) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Jerusalem', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ms));
}

function sameOrigin(request, url) {
  const o = request.headers.get('origin');
  return !o || o === url.origin;
}

async function readJson(request, max) {
  const t = await request.text();
  if (t.length > max) return null;
  try { return JSON.parse(t); } catch { return null; }
}

function cookie(request, name) {
  const c = request.headers.get('cookie') || '';
  for (const part of c.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

function json(o, s = 200, h = {}) {
  return new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', ...h } });
}

async function sha256(data) { return new Uint8Array(await crypto.subtle.digest('SHA-256', data)); }

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function concat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }

function b64u(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64u(str) {
  let s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
