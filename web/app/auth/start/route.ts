import { NextResponse } from 'next/server';
import { CLIENT_ID, OAUTH_COOKIE, newPending, redirectURI, sealPending, zeroidPublicURL } from '../../../lib/oauth';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

// GET /auth/start → redirect the browser to ZeroID's sign-in pages.
export async function GET() {
  const { pending, challenge } = newPending();
  const url = new URL('/authorize', zeroidPublicURL());
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: redirectURI(),
    state: pending.state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();
  const res = NextResponse.redirect(url, 303);
  // Lax (not Strict): the cookie must come back on ZeroID's cross-site
  // redirect to /auth/callback. Encrypted, HttpOnly, 10 minutes.
  res.cookies.set(OAUTH_COOKIE, sealPending(pending), { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 600 });
  res.headers.set('Cache-Control', 'no-store');
  return res;
}
