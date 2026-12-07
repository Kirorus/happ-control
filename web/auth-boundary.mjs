import {randomBytes, timingSafeEqual} from 'node:crypto';

const COOKIE_NAME = '__Host-happ-session';
const TOKEN_FORMAT = /^[A-Za-z0-9_-]{43}$/;
const token = () => randomBytes(32).toString('base64url');
const matchesToken = (candidate, expected) => typeof candidate === 'string' &&
  candidate.length === 43 && TOKEN_FORMAT.test(candidate) &&
  timingSafeEqual(Buffer.from(candidate), Buffer.from(expected));

// Accept a Node-style headers object, rejecting ambiguous/array-valued headers.
function header(headers, name) {
  if (!headers || typeof headers !== 'object') return undefined;
  const keys = Object.keys(headers).filter(key => key.toLowerCase() === name);
  if (keys.length !== 1 || typeof headers[keys[0]] !== 'string') return undefined;
  return headers[keys[0]];
}

function sessionId(headers) {
  const cookies = header(headers, 'cookie');
  if (!cookies) return undefined;
  let id;
  for (const part of cookies.split(';')) {
    const pair = part.trim();
    const equals = pair.indexOf('=');
    const name = equals === -1 ? pair : pair.slice(0, equals);
    if (name.trim() !== COOKIE_NAME) continue;
    if (name !== COOKIE_NAME || equals === -1 || id !== undefined) return undefined;
    id = pair.slice(equals + 1);
    if (id.length !== 43 || !TOKEN_FORMAT.test(id)) return undefined;
  }
  return id;
}
const deny = status => ({ok: false, status});
const nonempty = value => typeof value === 'string' && value.trim().length > 0;

function httpsUrl(value) {
  if (!nonempty(value) || !value.startsWith('https://') || /[\s\\?#]/.test(value)) {
    throw new TypeError('Invalid HTTPS URL');
  }
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new TypeError('Invalid HTTPS URL');
  }
  return url;
}

function sessionCookie(value, maxAge) {
  return `${COOKIE_NAME}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${maxAge}`;
}

/**
 * Local, single-owner, in-memory authentication boundary; not an OIDC verifier.
 *
 * verifyIdentity(proof) is a REQUIRED trusted server-side adapter. It must
 * complete protocol verification (including signature, issuer, client audience,
 * expiry, and callback state/nonce/PKCE and replay protection as applicable)
 * before resolving to {iss, sub, exp} (exp in Unix seconds), or reject. Never
 * implement it by decoding a token or copying request/forwarded identity claims.
 * Pass only the opaque login proof intended for that adapter to establishSession.
 *
 * Sessions rotate globally on each successful owner login and are not persisted.
 * The configured HTTPS origin is independent of Host and forwarded headers.
 *
 * Future transport contract: call authorize({method, headers}) on every protected
 * request, gate all actions on result.ok, and never mutate via GET/HEAD. Only run
 * logout via its protected POST path. Keep TLS and route/method enforcement in
 * the HTTPS transport; do not enable cross-origin access. Send setCookie only as
 * the Set-Cookie header, never as JSON. Deliver CSRF tokens only in the owner’s
 * authenticated same-origin response, with Cache-Control: no-store; do not log
 * proofs, session cookies or CSRF tokens. The OIDC callback adapter, HTTPS
 * transport, controller and production deployment are deliberately not wired here.
 */
export function createAuthBoundary({issuer, ownerSubject, origin, verifyIdentity,
  sessionTtlMs = 15 * 60_000, now = Date.now} = {}) {
  httpsUrl(issuer);
  if (httpsUrl(origin).origin !== origin || !nonempty(ownerSubject) ||
      typeof verifyIdentity !== 'function' || typeof now !== 'function' ||
      !Number.isSafeInteger(sessionTtlMs) || sessionTtlMs <= 0) {
    throw new TypeError('Invalid authentication configuration');
  }

  let active = null;

  async function establishSession(proof) {
    let verified;
    try {
      verified = await verifyIdentity(proof);
    } catch {
      return deny(401);
    }
    const time = now();
    if (!verified || !nonempty(verified.iss) || !nonempty(verified.sub) ||
        !Number.isSafeInteger(verified.exp) || !Number.isSafeInteger(verified.exp * 1000) ||
        !Number.isSafeInteger(time) || time < 0 || verified.exp * 1000 <= time) {
      return deny(401);
    }
    if (verified.iss !== issuer || verified.sub !== ownerSubject) return deny(403);

    const expiresAt = Math.min(time + sessionTtlMs, verified.exp * 1000);
    active = {id: token(), csrfToken: token(), expiresAt};
    return {ok: true, status: 200, identity: {iss: issuer, sub: ownerSubject},
      csrfToken: active.csrfToken, expiresAt,
      setCookie: sessionCookie(active.id, Math.floor((expiresAt - time) / 1000))};
  }

  function authorize(request) {
    const time = now();
    if (active && (!Number.isSafeInteger(time) || time < 0 || time >= active.expiresAt)) {
      active = null;
    }
    if (!active || !matchesToken(sessionId(request?.headers), active.id)) return deny(401);
    const method = request.method;
    if (method !== 'GET' && method !== 'HEAD') {
      if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) return deny(405);
      if (header(request.headers, 'origin') !== origin ||
          !matchesToken(header(request.headers, 'x-csrf-token'), active.csrfToken)) return deny(403);
    }
    return {ok: true, status: 200, identity: {iss: issuer, sub: ownerSubject},
      csrfToken: active.csrfToken, expiresAt: active.expiresAt};
  }

  function logout(request) {
    if (request?.method !== 'POST') return deny(405);
    const result = authorize(request);
    if (!result.ok) return result;
    active = null;
    return {ok: true, status: 200, setCookie: sessionCookie('', 0)};
  }

  return {establishSession, authorize, logout};
}
