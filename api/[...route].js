const crypto = require('crypto');

const UPSTASH_URL = process.env.UPSTASH_REDIS_REST_URL;
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const VPLINK_API_URL = process.env.VPLINK_API_URL || 'https://vplink.in/api';
const VPLINK_API_TOKEN = process.env.VPLINK_API_TOKEN;
const ADMIN_MASTER_KEY = process.env.ADMIN_MASTER_KEY || '';
const SESSION_TTL = 600;                 // 10 minutes
const MIN_WAIT_MS = 120000;              // 2 minutes, server-side only
const ACCESS_TTL = 86400;                // 24 hours
const LINK_WINDOW_MS = 600000;           // rolling 10 minutes
const MAX_LINKS = 3;
const BYPASS_TTL = 86400;
const MAX_BYPASS = 5;
const BROWSER_COOKIE = 'pg_browser';
const ACCESS_COOKIE = 'pg_access';
const ADMIN_COOKIE = 'pg_admin';

function send(res, status, body, headers = {}) {
  res.statusCode = status;
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}
function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > 0) { try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch (_) {} }
  });
  return out;
}
function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}
function browserId(req, res) {
  const existing = cookies(req)[BROWSER_COOKIE];
  if (existing && /^[a-f0-9-]{36}$/i.test(existing)) return existing;
  const id = crypto.randomUUID();
  res.setHeader('Set-Cookie', cookie(BROWSER_COOKIE, id, 31536000));
  return id;
}
function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || String(req.headers['x-real-ip'] || '').trim() || String(req.socket && req.socket.remoteAddress || 'unknown');
}
function adminSignature(id) {
  return crypto.createHmac('sha256', ADMIN_MASTER_KEY).update(`prime-ghost-admin:${id}`).digest('hex');
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function isAdmin(req) {
  if (!ADMIN_MASTER_KEY) return false;
  const c = cookies(req);
  const id = c[BROWSER_COOKIE], sig = c[ADMIN_COOKIE];
  return !!(id && /^[a-f0-9-]{36}$/i.test(id) && sig && safeEqual(sig, adminSignature(id)));
}
async function redis(command) {
  if (!UPSTASH_URL || !UPSTASH_TOKEN) throw new Error('redis_config');
  const r = await fetch(UPSTASH_URL, { method: 'POST', headers: { Authorization: `Bearer ${UPSTASH_TOKEN}`, 'Content-Type': 'application/json' }, body: JSON.stringify(command) });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error('redis_request');
  return j.result;
}
async function getJson(key) {
  const v = await redis(['GET', key]);
  if (!v) return null;
  try { return typeof v === 'string' ? JSON.parse(v) : v; } catch (_) { return null; }
}
async function setJson(key, value, ttl) { return redis(['SET', key, JSON.stringify(value), 'EX', ttl]); }
function safeReturnTo(v) { return typeof v === 'string' && /^#\/[A-Za-z0-9_~%./-]*$/.test(v) ? v : '#/'; }
function actionFrom(req) {
  const url = new URL(req.url, `https://${req.headers.host || 'localhost'}`);
  const parts = url.pathname.split('/').filter(Boolean);
  return { action: parts[parts.length - 1] || '', url };
}
async function readBody(req) {
  let body = '';
  for await (const chunk of req) body += chunk;
  return body ? JSON.parse(body) : {};
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try {
    const { action, url } = actionFrom(req);

    // Optional admin master URL. If ADMIN_MASTER_KEY is unset, this route stays disabled
    // and the public site continues working normally.
    if (action === 'admin-access' && req.method === 'GET') {
      if (!ADMIN_MASTER_KEY) { res.statusCode = 404; return res.end('Not found'); }
      const supplied = url.searchParams.get('key') || '';
      if (!safeEqual(supplied, ADMIN_MASTER_KEY)) { res.statusCode = 403; return res.end('Access denied'); }
      const id = browserId(req, res);
      const headers = { 'Set-Cookie': [cookie(BROWSER_COOKIE, id, 31536000), cookie(ADMIN_COOKIE, adminSignature(id), 31536000)], Location: '/' };
      res.statusCode = 302;
      for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
      return res.end();
    }

    if (action === 'access' && req.method === 'GET') {
      const id = browserId(req, res);
      if (isAdmin(req)) return send(res, 200, { allowed: true, admin: true });
      const token = cookies(req)[ACCESS_COOKIE];
      if (!token) return send(res, 200, { allowed: false });
      const grant = await getJson(`pg:grant:${token}`);
      return send(res, 200, { allowed: !!(grant && grant.browserId === id && grant.ip === clientIp(req)) });
    }

    if (action === 'shorten' && req.method === 'POST') {
      const id = browserId(req, res);
      if (isAdmin(req)) return send(res, 200, { admin: true, url: '/' });
      const ip = clientIp(req);
      if (await redis(['EXISTS', `pg:block:${id}`])) return send(res, 429, { error: 'Maximum try limit puri ho gai hai. Kuch der baad dobara try karein.' });
      if (!VPLINK_API_TOKEN) return send(res, 500, { error: 'Server error. Please try again later.' });
      const data = await readBody(req);
      const sid = crypto.randomUUID();
      const returnTo = safeReturnTo(data.returnTo);

      // Rolling 10-minute limit: max 3 link creations per browser.
      const limitScript = `local k=KEYS[1]; local now=tonumber(ARGV[1]); local win=tonumber(ARGV[2]); local max=tonumber(ARGV[3]); local member=ARGV[4]; redis.call('ZREMRANGEBYSCORE',k,'-inf',now-win); local n=redis.call('ZCARD',k); if n>=max then return 0 end; redis.call('ZADD',k,now,member); redis.call('PEXPIRE',k,win); return n+1`;
      const allowed = Number(await redis(['EVAL', limitScript, '1', `pg:linklimit:${id}`, String(Date.now()), String(LINK_WINDOW_MS), String(MAX_LINKS), sid]));
      if (!allowed) return send(res, 429, { error: 'Maximum try limit puri ho gai hai. Kuch der baad dobara try karein.' });

      // Invalidate the previous pending session for this browser before creating a new one.
      const oldSid = await redis(['GET', `pg:active:${id}`]);
      if (oldSid) await redis(['DEL', `pg:sess:${oldSid}`]);
      await redis(['SET', `pg:active:${id}`, sid, 'EX', SESSION_TTL]);
      await setJson(`pg:sess:${sid}`, { browserId: id, ip, createdAt: Date.now(), returnTo, used: false }, SESSION_TTL);

      try {
        const callback = `https://${req.headers.host}/api/return?sid=${encodeURIComponent(sid)}`;
        const api = new URL(VPLINK_API_URL);
        api.searchParams.set('api', VPLINK_API_TOKEN);
        api.searchParams.set('url', callback);
        api.searchParams.set('format', 'json');
        const vr = await fetch(api.toString(), { method: 'GET', headers: { Accept: 'application/json' } });
        const raw = await vr.text();
        let result; try { result = JSON.parse(raw); } catch (_) { result = null; }
        const shortUrl = result && (result.shortenedUrl || result.shortened_url || result.shorturl || result.url);
        if (!vr.ok || !shortUrl || result.status === 'error') throw new Error('shortener_failed');
        return send(res, 200, { url: shortUrl });
      } catch (_) {
        await redis(['DEL', `pg:sess:${sid}`, `pg:active:${id}`]);
        return send(res, 502, { error: 'Server error. Please try again later.' });
      }
    }

    if (action === 'return' && req.method === 'GET') {
      const sid = url.searchParams.get('sid');
      if (!sid) { res.statusCode = 400; return res.end('Verification failed.'); }
      const sess = await getJson(`pg:sess:${sid}`);
      if (!sess || sess.used || await redis(['GET', `pg:active:${sess.browserId}`]) !== sid) { res.statusCode = 410; return res.end('Verification failed.'); }
      res.statusCode = 302;
      res.setHeader('Location', `/?verify_sid=${encodeURIComponent(sid)}${safeReturnTo(sess.returnTo)}`);
      return res.end();
    }

    if (action === 'verify' && req.method === 'POST') {
      const id = cookies(req)[BROWSER_COOKIE];
      if (!id || !/^[a-f0-9-]{36}$/i.test(id)) return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      if (isAdmin(req)) return send(res, 200, { allowed: true, admin: true });
      if (await redis(['EXISTS', `pg:block:${id}`])) return send(res, 403, { allowed: false, blocked: true, error: 'Maximum try limit puri ho gai hai. Kuch der baad dobara try karein.' });
      const data = await readBody(req);
      const sid = String(data.sid || '');
      if (!/^[0-9a-f-]{36}$/i.test(sid)) return send(res, 400, { allowed: false, error: 'Verification failed. Please try again.' });
      const activeSid = await redis(['GET', `pg:active:${id}`]);
      if (activeSid !== sid) return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      const key = `pg:sess:${sid}`;
      const rawSession = await redis(['EVAL', "local v=redis.call('GET',KEYS[1]); if v then redis.call('DEL',KEYS[1]); end; return v", '1', key]);
      let sess = null; try { sess = rawSession ? JSON.parse(rawSession) : null; } catch (_) {}
      if (!sess || sess.browserId !== id || sess.ip !== clientIp(req)) return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      const elapsed = Date.now() - Number(sess.createdAt || 0);
      if (elapsed < MIN_WAIT_MS) {
        const count = Number(await redis(['INCR', `pg:bypass:${id}`]));
        if (count === 1) await redis(['EXPIRE', `pg:bypass:${id}`, BYPASS_TTL]);
        await redis(['DEL', `pg:active:${id}`]);
        if (count >= MAX_BYPASS) {
          await redis(['SET', `pg:block:${id}`, '1', 'EX', BYPASS_TTL]);
          return send(res, 403, { allowed: false, blocked: true, error: 'Maximum try limit puri ho gai hai. Kuch der baad dobara try karein.' });
        }
        return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      }
      const token = crypto.randomUUID();
      await setJson(`pg:grant:${token}`, { browserId: id, ip: clientIp(req), createdAt: Date.now() }, ACCESS_TTL);
      await redis(['DEL', `pg:active:${id}`]);
      res.setHeader('Set-Cookie', [cookie(BROWSER_COOKIE, id, 31536000), cookie(ACCESS_COOKIE, token, ACCESS_TTL)]);
      return send(res, 200, { allowed: true, expiresIn: ACCESS_TTL });
    }

    return send(res, 404, { error: 'Server error. Please try again later.' });
  } catch (e) {
    console.error('PRIME GHOST API error:', e && e.message ? e.message : 'unknown');
    return send(res, 500, { error: 'Server error. Please try again later.' });
  }
};
