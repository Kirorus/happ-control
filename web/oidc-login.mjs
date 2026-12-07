import {randomBytes} from 'node:crypto';
import * as oidc from 'openid-client';

const COOKIE = '__Host-happ-oidc';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const nonempty = value => typeof value === 'string' && value.trim().length > 0;
const rejected = () => new Error('OIDC login rejected');

function httpsUrl(value) {
  if (!nonempty(value) || !value.startsWith('https://') || /[\s\\?#]/.test(value)) {
    throw new TypeError('Invalid OIDC HTTPS URL');
  }
  const url = new URL(value);
  if (url.username || url.password || url.protocol !== 'https:') {
    throw new TypeError('Invalid OIDC HTTPS URL');
  }
  return url;
}

function cookie(value, maxAge) {
  return `${COOKIE}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
}

function browserId(headers) {
  if (!headers || typeof headers !== 'object') return undefined;
  const names = Object.keys(headers).filter(name => name.toLowerCase() === 'cookie');
  if (names.length !== 1 || typeof headers[names[0]] !== 'string') return undefined;
  let id;
  for (const part of headers[names[0]].split(';')) {
    const pair = part.trim();
    const equals = pair.indexOf('=');
    const name = equals === -1 ? pair : pair.slice(0, equals);
    if (name.trim() !== COOKIE) continue;
    if (name !== COOKIE || equals === -1 || id !== undefined) return undefined;
    id = pair.slice(equals + 1);
    if (id.length !== 43 || !TOKEN.test(id)) return undefined;
  }
  return id;
}

/**
 * Confidential OIDC client (authorization code / query response / S256 PKCE).
 * All configuration, including optional fetch and clock dependencies, is trusted
 * server-side configuration; never construct it from request headers or input.
 * No session or authorization decision is made here: use verifyIdentity as the
 * verifier in createAuthBoundary, which checks the immutable owner subject.
 *
 * Transport: serve startLogin's location as an HTTPS redirect and setCookie only
 * as a Set-Cookie header. On the configured GET callback, supply the absolute
 * callbackUrl (use the configured origin, not Host/forwarded headers) and the
 * actual browser's Node-style headers. Send clearCookie on callback completion,
 * including rejection. Do not log these URLs, cookies, proofs or library errors.
 * Use no-store responses. SameSite=Lax permits the IdP's top-level GET redirect.
 * Transactions are single-process, bounded, nonpersistent and consumed before
 * token exchange. A restart or an overlapping browser login can require retry.
 */
export async function createOidcLogin({issuer, clientId, clientSecret, redirectUri,
  transactionTtlMs = 5 * 60_000, maxPending = 128, now = Date.now, fetch} = {}) {
  const issuerUrl = httpsUrl(issuer);
  const callback = httpsUrl(redirectUri);
  if (callback.href !== redirectUri || !nonempty(clientId) || !nonempty(clientSecret) ||
      !Number.isSafeInteger(transactionTtlMs) || transactionTtlMs < 1000 ||
      !Number.isSafeInteger(maxPending) || maxPending < 1 || typeof now !== 'function' ||
      (fetch !== undefined && typeof fetch !== 'function')) {
    throw new TypeError('Invalid OIDC configuration');
  }
  let config;
  try {
    config = await oidc.discovery(issuerUrl, clientId, {client_secret: clientSecret,
      id_token_signed_response_alg: 'RS256'}, oidc.ClientSecretBasic(), {
      execute: [oidc.enableNonRepudiationChecks],
      ...(fetch ? {[oidc.customFetch]: fetch} : {}),
    });
    const metadata = config.serverMetadata();
    if (metadata.issuer !== issuer || !Array.isArray(metadata.code_challenge_methods_supported) ||
        !metadata.code_challenge_methods_supported.includes('S256')) {
      throw rejected();
    }
    for (const endpoint of [metadata.authorization_endpoint, metadata.token_endpoint, metadata.jwks_uri]) {
      httpsUrl(endpoint);
    }
  } catch {
    throw new Error('OIDC discovery rejected');
  }

  const pending = new Map();
  const time = () => {
    const value = now();
    if (!Number.isSafeInteger(value) || value < 0 || !Number.isSafeInteger(value + transactionTtlMs)) {
      throw rejected();
    }
    return value;
  };

  async function startLogin() {
    const verifier = oidc.randomPKCECodeVerifier();
    const challenge = await oidc.calculatePKCECodeChallenge(verifier);
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const location = oidc.buildAuthorizationUrl(config, {redirect_uri: redirectUri,
      response_type: 'code', response_mode: 'query', scope: 'openid',
      code_challenge: challenge, code_challenge_method: 'S256', state, nonce}).href;
    const started = time();
    for (const [id, transaction] of pending) {
      if (transaction.expiresAt <= started) pending.delete(id);
    }
    if (pending.size >= maxPending) throw rejected();
    const id = randomBytes(32).toString('base64url');
    pending.set(id, {verifier, state, nonce, expiresAt: started + transactionTtlMs});
    return {location, setCookie: cookie(id, Math.floor(transactionTtlMs / 1000))};
  }

  async function verifyIdentity(proof) {
    try {
      const id = browserId(proof?.headers);
      const transaction = pending.get(id);
      if (!transaction) throw rejected();
      pending.delete(id);
      if (time() >= transaction.expiresAt) throw rejected();
      const raw = proof?.callbackUrl;
      if (typeof raw !== 'string' || !raw.startsWith(`${redirectUri}?`) || /[\s\\#]/.test(raw)) {
        throw rejected();
      }
      const url = new URL(raw);
      const tokens = await oidc.authorizationCodeGrant(config, url, {expectedState: transaction.state,
        expectedNonce: transaction.nonce, pkceCodeVerifier: transaction.verifier, idTokenExpected: true});
      const claims = tokens.claims();
      const completed = time();
      if (!claims || claims.iss !== issuer || !nonempty(claims.sub) ||
          !Number.isSafeInteger(claims.exp) || !Number.isSafeInteger(claims.exp * 1000) ||
          claims.exp * 1000 <= completed || completed >= transaction.expiresAt) throw rejected();
      return {iss: claims.iss, sub: claims.sub, exp: claims.exp};
    } catch {
      // Library errors may contain authorization responses or token material.
      throw rejected();
    }
  }

  return {startLogin, verifyIdentity, clearCookie: cookie('', 0)};
}
