import { NextRequest, NextResponse } from 'next/server';
import { EXPIRED, OAUTH_COOKIE, SESSION_COOKIE, openPending, redirectURI, sameString } from '../../../lib/oauth';
import { relayHeaders, zeroidRequest } from '../../../lib/zeroid';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function toLogin(request: NextRequest, error: string) {
  const res = NextResponse.redirect(new URL(`/login?error=${error}`, request.url), 303);
  res.cookies.set(OAUTH_COOKIE, '', EXPIRED);
  res.headers.set('Cache-Control', 'no-store');
  return res;
}

// GET /auth/callback?code=…&state=… (ZeroID redirects the browser here)
export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams;
  const pending = openPending(request.cookies.get(OAUTH_COOKIE)?.value);
  const state = q.get('state') ?? '';
  // state must match the value bound to THIS browser: stops login CSRF
  // (an attacker pushing their own code into the victim's browser).
  if (!pending || !state || !sameString(state, pending.state)) return toLogin(request, 'state');
  if (q.get('error')) return toLogin(request, q.get('error') === 'access_denied' ? 'cancelled' : 'zeroid');
  const code = q.get('code') ?? '';
  if (!/^[A-Za-z0-9_-]{20,128}$/.test(code)) return toLogin(request, 'zeroid');

  try {
    // Server-to-server over mTLS: the portal proves who it is with its
    // client certificate; the PKCE verifier proves it started this flow.
    const up = await zeroidRequest('POST', '/oauth/token', { ...relayHeaders(request.headers), 'Content-Type': 'application/json' },
      JSON.stringify({ grant_type: 'authorization_code', code, redirect_uri: redirectURI(), code_verifier: pending.verifier }));
    const data = JSON.parse(up.body) as { session_token?: unknown; expires_in?: unknown };
    if (up.status !== 200 || typeof data.session_token !== 'string' || typeof data.expires_in !== 'number') return toLogin(request, 'exchange');
    const res = NextResponse.redirect(new URL('/portal', request.url), 303);
    res.cookies.set(OAUTH_COOKIE, '', EXPIRED);
    // Opaque handle; the session itself lives in ZeroID (server-side, revocable).
    res.cookies.set(SESSION_COOKIE, data.session_token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: Math.min(data.expires_in, 3600) });
    res.headers.set('Cache-Control', 'no-store');
    return res;
  } catch (err) {
    console.error('[auth callback]', err instanceof Error ? err.message : err);
    return toLogin(request, 'unavailable');
  }
}
