import { NextRequest, NextResponse } from 'next/server';
import { EXPIRED, SESSION_COOKIE } from '../../../lib/oauth';
import { relayHeaders, zeroidRequest } from '../../../lib/zeroid';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

// POST /auth/logout — revoke the session in ZeroID, then drop the cookie.
export async function POST(request: NextRequest) {
  if (request.headers.get('origin') !== request.nextUrl.origin) {
    return NextResponse.json({ message: 'Origin not allowed.' }, { status: 403 });
  }
  const token = request.cookies.get(SESSION_COOKIE)?.value;
  if (token && /^[A-Za-z0-9_-]{20,128}$/.test(token)) {
    try {
      await zeroidRequest('POST', '/oauth/session/revoke', { ...relayHeaders(request.headers), 'X-ZeroID-Session': token });
    } catch (err) {
      console.error('[logout]', err instanceof Error ? err.message : err);
    }
  }
  const res = NextResponse.redirect(new URL('/login?m=signedout', request.url), 303);
  res.cookies.set(SESSION_COOKIE, '', EXPIRED);
  res.headers.set('Cache-Control', 'no-store');
  return res;
}
