// Server-side session lookup for the client portal (Samip).
//
// The portal never decides on its own whether someone is logged in. It
// forwards the browser's cookie to the Go identity service and trusts only the
// service's answer (server-side sessions, OWASP A01/A08). Import this file only
// from server components.
//
// ─── Contract with ZeroID ───
//   GET  {ZEROID_API_URL}/oauth/session   (HTTPS + mTLS, see lib/zeroid.ts)
//        X-ZeroID-Session: <opaque handle from the portal's session cookie>
//        200 → MeResponse JSON        401 → not logged in (expired/revoked)
//   POST /oauth/session/revoke   (app/auth/logout/route.ts)
// The session lives in ZeroID: idle/absolute expiry and revocation (logout,
// "sign out everywhere", lockout, password reset) apply instantly here too.
// ─────────────────────────────────────────────────────────────────────────
import { cookies, headers } from 'next/headers';
import { SESSION_COOKIE } from './oauth';
import { relayHeaders, zeroidRequest } from './zeroid';

export const ME_PATH = '/oauth/session';

export type AuthEvent = {
  type: string;      // matches auth_events.event_type in db/migrations/001_init.sql
  success: boolean;
  ip: string | null;
  at: string;        // ISO timestamp
};

export type MeResponse = {
  email: string;
  emailVerified: boolean;
  mfaEnrolled?: boolean;
  recoveryCodesRemaining?: number;
  accountUrl?: string;           // ZeroID account page (security settings)
  session: {
    startedAt: string;
    expiresAt: string;          // absolute 1-hour limit
    lastSeenAt?: string;
    idleTimeoutSeconds?: number; // 10 minutes
    mfaAt?: string;              // last TOTP check
    freshMfa?: boolean;          // TOTP within the last 5 minutes
  };
  recentEvents: AuthEvent[];
};

/** Returns the logged-in user, or null if there is no valid session. */
export async function getCurrentUser(): Promise<MeResponse | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token || !/^[A-Za-z0-9_-]{20,128}$/.test(token)) return null; // deny by default

  try {
    const response = await zeroidRequest('GET', ME_PATH, { ...relayHeaders(await headers()), 'X-ZeroID-Session': token }, undefined, 5000);
    if (response.status !== 200) return null;
    const data: unknown = JSON.parse(response.body);
    return isMeResponse(data) ? data : null; // never trust an unexpected shape
  } catch {
    return null; // service down → treat as logged out (fail closed)
  }
}

function isMeResponse(value: unknown): value is MeResponse {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  const s = v.session as Record<string, unknown> | undefined;
  return (
    typeof v.email === 'string' &&
    typeof v.emailVerified === 'boolean' &&
    typeof s === 'object' && s !== null &&
    typeof s.startedAt === 'string' &&
    typeof s.expiresAt === 'string' &&
    Array.isArray(v.recentEvents)
  );
}
