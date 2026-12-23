const crypto = require('crypto');

const UPSTASH_URL = process.env.UPSTASH_REDIS_REST_URL;
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const VPLINK_API_URL = process.env.VPLINK_API_URL || 'https://vplink.in/api';
const VPLINK_API_TOKEN = process.env.VPLINK_API_TOKEN;
const SESSION_TTL = 600;       // 10 minutes
const MIN_WAIT_MS = 60000;     // 1 minute, enforced only on server
const ACCESS_TTL = 86400;      // 24 hours
const LINK_WINDOW_MS = 600000; // 10 minutes
const MAX_LINKS = 3;
const BYPASS_TTL = 86400;
const MAX_BYPASS = 5;
const BROWSER_COOKIE = 'pg_browser';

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
    if (i > 0) {
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
      catch (_) {}
    }
  });
  return out;
}
function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}
function getBrowserId(req, res) {
  const existing = cookies(req)[BROWSER_COOKIE];
  if (existing && /^[a-f0-9-]{36}$/i.test(existing)) return existing;
  const id = crypto.randomUUID();
  res.setHeader('Set-Cookie', cookie(BROWSER_COOKIE, id, 31536000));
  return id;
}
async function redis(command) {
  if (!UPSTASH_URL || !UPSTASH_TOKEN) throw new Error('redis_config');
  const r = await fetch(UPSTASH_URL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${UPSTASH_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(command)
  });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error('redis_request');
  return j.result;
}
async function getJson(key) {
  const v = await redis(['GET', key]);
  if (!v) return null;
  try { return typeof v === 'string' ? JSON.parse(v) : v; }
  catch (_) { return null; }
}
async function setJson(key, value, ttl) {
  return redis(['SET', key, JSON.stringify(value), 'EX', ttl]);
}
function safeReturnTo(v) {
  return typeof v === 'string' && /^#\/[A-Za-z0-9_~%./-]*$/.test(v) ? v : '#/';
}
function actionFrom(req) {
  const u = new URL(req.url, `https://${req.headers.host || 'localhost'}`);
  return { action: u.pathname.split('/').filter(Boolean).pop() || '', url: u };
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

    if (action === 'access' && req.method === 'GET') {
      const browserId = getBrowserId(req, res);
      const token = cookies(req).pg_access;
      if (!token) return send(res, 200, { allowed: false });
      const grant = await getJson(`pg:grant:${token}`);
      return send(res, 200, { allowed: !!(grant && grant.browserId === browserId) });
    }

    if (action === 'shorten' && req.method === 'POST') {
      const browserId = getBrowserId(req, res);
      const blocked = await redis(['EXISTS', `pg:block:${browserId}`]);
      if (blocked) return send(res, 429, { error: 'Verification attempts exhausted. Please try again later.' });
      if (!VPLINK_API_TOKEN) return send(res, 500, { error: 'Server error. Please try again later.' });
      const data = await readBody(req);
      const sid = crypto.randomUUID();
      const returnTo = safeReturnTo(data.returnTo);

      // Atomically allow at most 3 link creations in any rolling 10-minute window.
      const limitScript = `
        local key = KEYS[1]
        local now = tonumber(ARGV[1])
        local window = tonumber(ARGV[2])
        local max = tonumber(ARGV[3])
        local member = ARGV[4]
        redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
        local count = redis.call('ZCARD', key)
        if count >= max then return 0 end
        redis.call('ZADD', key, now, member)
        redis.call('PEXPIRE', key, window)
        return count + 1
      `;
      const allowed = Number(await redis(['EVAL', limitScript, '1', `pg:linklimit:${browserId}`, String(Date.now()), String(LINK_WINDOW_MS), String(MAX_LINKS), sid]));
      if (!allowed) return send(res, 429, { error: 'Unable to create verification link. Please try again later.' });

      await setJson(`pg:sess:${sid}`, { browserId, createdAt: Date.now(), returnTo, used: false }, SESSION_TTL);
      const callback = `https://${req.headers.host}/api/return?sid=${encodeURIComponent(sid)}`;
      const api = new URL(VPLINK_API_URL);
      api.searchParams.set('api', VPLINK_API_TOKEN);
      api.searchParams.set('url', callback);
      api.searchParams.set('format', 'json');
      const vr = await fetch(api.toString(), { method: 'GET', headers: { Accept: 'application/json' } });
      const raw = await vr.text();
      let result;
      try { result = JSON.parse(raw); } catch (_) { result = null; }
      const shortUrl = result && (result.shortenedUrl || result.shortened_url || result.shorturl || result.url);
      if (!vr.ok || !shortUrl || result.status === 'error') {
        await redis(['DEL', `pg:sess:${sid}`]);
        return send(res, 502, { error: 'Unable to create verification link. Please try again later.' });
      }
      return send(res, 200, { url: shortUrl });
    }

    if (action === 'return' && req.method === 'GET') {
      const sid = url.searchParams.get('sid');
      if (!sid) { res.statusCode = 400; return res.end('Verification failed.'); }
      const sess = await getJson(`pg:sess:${sid}`);
      if (!sess || sess.used) { res.statusCode = 410; return res.end('Verification failed.'); }
      res.statusCode = 302;
      res.setHeader('Location', `/?verify_sid=${encodeURIComponent(sid)}${safeReturnTo(sess.returnTo)}`);
      return res.end();
    }

    if (action === 'verify' && req.method === 'POST') {
      const browserId = cookies(req)[BROWSER_COOKIE];
      if (!browserId || !/^[a-f0-9-]{36}$/i.test(browserId)) {
        return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      }
      const blocked = await redis(['EXISTS', `pg:block:${browserId}`]);
      if (blocked) return send(res, 403, { allowed: false, blocked: true, error: 'Verification attempts exhausted. Please try again later.' });
      const data = await readBody(req);
      const sid = String(data.sid || '');
      if (!/^[0-9a-f-]{36}$/i.test(sid)) return send(res, 400, { allowed: false, error: 'Verification failed. Please try again.' });
      const key = `pg:sess:${sid}`;
      // Atomically read-and-delete: concurrent/replayed requests cannot reuse one SID.
      const rawSession = await redis(['EVAL', "local v = redis.call('GET', KEYS[1]); if v then redis.call('DEL', KEYS[1]); end; return v", '1', key]);
      let sess = null;
      try { sess = rawSession ? JSON.parse(rawSession) : null; } catch (_) {}
      if (!sess || sess.used || sess.browserId !== browserId) {
        return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      }
      const elapsed = Date.now() - Number(sess.createdAt || 0);
      if (elapsed < MIN_WAIT_MS) {
        const count = Number(await redis(['INCR', `pg:bypass:${browserId}`]));
        if (count === 1) await redis(['EXPIRE', `pg:bypass:${browserId}`, BYPASS_TTL]);
        if (count >= MAX_BYPASS) {
          await redis(['SET', `pg:block:${browserId}`, '1', 'EX', BYPASS_TTL]);
          return send(res, 403, { allowed: false, blocked: true, error: 'Verification attempts exhausted. Please try again later.' });
        }
        return send(res, 403, { allowed: false, error: 'Verification failed. Please try again.' });
      }

      const token = crypto.randomUUID();
      await setJson(`pg:grant:${token}`, { browserId, createdAt: Date.now() }, ACCESS_TTL);
      res.setHeader('Set-Cookie', [
        cookie(BROWSER_COOKIE, browserId, 31536000),
        cookie('pg_access', token, ACCESS_TTL)
      ]);
      return send(res, 200, { allowed: true, expiresIn: ACCESS_TTL });
    }

    return send(res, 404, { error: 'Server error. Please try again later.' });
  } catch (e) {
    console.error('PRIME GHOST API error:', e && e.message ? e.message : 'unknown');
    return send(res, 500, { error: 'Server error. Please try again later.' });
  }
};
