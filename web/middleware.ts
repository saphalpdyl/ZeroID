import { NextRequest, NextResponse } from 'next/server';

export function middleware(request: NextRequest) {
  // Deny by default (Saphal): no portal session cookie at all -> /login
  // with an empty redirect. The portal page still validates real sessions
  // with the identity service; this only short-circuits obvious cases.
  if (request.nextUrl.pathname.startsWith('/portal') && !request.cookies.has('__Host-portal_session')) {
    return new NextResponse(null, { status: 307, headers: { Location: new URL('/login', request.url).toString(), 'Cache-Control': 'no-store' } });
  }
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64');
  const policy = [
    "default-src 'self'",
    // 'unsafe-eval' only in `npm run dev` (Next.js hot reload needs it); production stays strict.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${process.env.NODE_ENV === 'development' ? " 'unsafe-eval'" : ''}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "object-src 'none'",
    "upgrade-insecure-requests",
  ].join('; ');
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', policy);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set('Content-Security-Policy', policy);
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('Referrer-Policy', 'same-origin');
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  return response;
}

export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
