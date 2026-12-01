// "Sign in with ZeroID" for this example customer portal (Saphal).
//
// OAuth 2.0 authorization-code flow with PKCE (RFC 6749 + RFC 7636):
//   /auth/start     → state + PKCE verifier kept in a short-lived encrypted,
//                     HttpOnly cookie; browser redirected to ZeroID /authorize
//   (user signs in on ZeroID's own pages: password + TOTP)
//   /auth/callback  → state checked, code exchanged server-to-server over
//                     mTLS, portal session cookie set
// The portal never sees the user's password or authenticator code.
import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';

export const CLIENT_ID = process.env.ZEROID_CLIENT_ID || 'portal';
export const OAUTH_COOKIE = '__Host-portal_oauth';
export const SESSION_COOKIE = '__Host-portal_session';

export function zeroidPublicURL(): string {
  const u = process.env.ZEROID_PUBLIC_URL;
  if (!u) throw new Error('ZEROID_PUBLIC_URL is not set');
  return u.replace(/\/$/, '');
}

export function redirectURI(): string {
  const u = process.env.ZEROID_REDIRECT_URI;
  if (!u) throw new Error('ZEROID_REDIRECT_URI is not set');
  return u;
}

function secret(): Buffer {
  const s = process.env.PORTAL_COOKIE_SECRET;
  if (!s || Buffer.from(s, 'base64').length < 32) throw new Error('PORTAL_COOKIE_SECRET must be 32+ random bytes (base64)');
  return Buffer.from(s, 'base64');
}

const b64url = (b: Buffer) => b.toString('base64url');

export type Pending = { state: string; verifier: string; exp: number };

/** New state + PKCE verifier, and the S256 challenge sent to ZeroID. */
export function newPending(): { pending: Pending; challenge: string } {
  const pending = { state: b64url(randomBytes(32)), verifier: b64url(randomBytes(48)), exp: Date.now() + 10 * 60_000 };
  return { pending, challenge: b64url(createHash('sha256').update(pending.verifier).digest()) };
}

// The pending-flow cookie is ENCRYPTED and authenticated (AES-256-GCM), so
// the PKCE verifier is never readable even by something logging cookies.
const AAD = Buffer.from('acme-portal-oauth-v1');

export function sealPending(p: Pending): string {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', secret().subarray(0, 32), iv, { authTagLength: 16 });
  c.setAAD(AAD);
  const ct = Buffer.concat([c.update(JSON.stringify(p), 'utf8'), c.final()]);
  return [iv, ct, c.getAuthTag()].map(b64url).join('.');
}

export function openPending(value: string | undefined): Pending | null {
  if (!value || value.length > 1024) return null;
  const parts = value.split('.');
  if (parts.length !== 3) return null;
  try {
    const [iv, ct, tag] = parts.map((x) => Buffer.from(x, 'base64url'));
    if (iv.length !== 12 || tag.length !== 16) return null;
    const d = createDecipheriv('aes-256-gcm', secret().subarray(0, 32), iv, { authTagLength: 16 });
    d.setAAD(AAD);
    d.setAuthTag(tag);
    const p = JSON.parse(Buffer.concat([d.update(ct), d.final()]).toString('utf8')) as Pending;
    if (typeof p.state !== 'string' || typeof p.verifier !== 'string' || typeof p.exp !== 'number' || p.exp < Date.now()) return null;
    return p;
  } catch { return null; } // wrong key, tampered or malformed
}

export function sameString(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Expire a __Host- cookie. Browsers ignore a deletion of a __Host- cookie
 *  unless it repeats Secure and Path=/ (cookies.delete() omits Secure). */
export const EXPIRED = { httpOnly: true, secure: true, sameSite: 'lax' as const, path: '/', maxAge: 0 };
