// Client portal (Samip): the page a user reaches after password + TOTP.
// Rendered on the server for every request; without a valid server-side
// session the user is redirected to /login (deny by default, OWASP A01).
import { redirect } from 'next/navigation';
import { getCurrentUser, type AuthEvent } from '../../lib/session';
import SessionWatcher from './SessionWatcher';

export const dynamic = 'force-dynamic';
export const metadata = { title: 'Your records · Acme' };

const EVENT_LABELS: Record<string, string> = {
  register: 'Account created',
  email_verify: 'Email verified',
  login_password: 'Password check',
  login_totp: 'Authenticator code',
  login_recovery_code: 'Recovery code used',
  lockout: 'Account locked',
  logout: 'Signed out',
  session_revoked: 'Session revoked',
  totp_enroll: 'Authenticator enrollment',
  password_reset_request: 'Password reset requested',
  password_reset: 'Password reset',
  mfa_stepup: 'Authenticator re-confirmed',
  recovery_codes_regenerated: 'Recovery codes regenerated',
  csrf_rejected: 'Blocked request (CSRF)',
  rate_limited: 'Rate limited',
  admin_action: 'Administrator action',
  oauth_authorize: 'Sign-in with ZeroID',
  oauth_token: 'Acme session started',
};

function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? 'unknown'
    : date.toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
}

function EventRow({ event }: { event: AuthEvent }) {
  // React escapes all of these values, so attacker-controlled text
  // (e.g. a user agent or email) cannot inject HTML (XSS).
  return (
    <tr>
      <td>{EVENT_LABELS[event.type] ?? event.type}</td>
      <td className={event.success ? 'success' : 'error'}>{event.success ? 'Success' : 'Failed'}</td>
      <td>{event.ip ?? '—'}</td>
      <td>{formatTime(event.at)}</td>
    </tr>
  );
}

export default async function Portal() {
  const user = await getCurrentUser();
  if (!user) redirect('/login');

  return (
    <section className="panel wide">
      <div className="kicker">Client portal</div>
      <h1>You&apos;re signed in</h1>
      <p className="muted">Signed in with ZeroID (password + authenticator). Acme only holds an opaque session handle; the session itself lives in ZeroID and can be revoked there instantly.</p>

      <dl className="facts">
        <div><dt>Account</dt><dd>{user.email}</dd></div>
        <div><dt>Email</dt><dd className={user.emailVerified ? 'success' : 'error'}>{user.emailVerified ? 'Verified' : 'Not verified'}</dd></div>
        <div><dt>Session started</dt><dd>{formatTime(user.session.startedAt)}</dd></div>
        <div><dt>Session expires</dt><dd>{formatTime(user.session.expiresAt)}</dd></div>
      </dl>
      <p className="muted small">Sessions end after 10 minutes of inactivity and always after 1 hour.</p>
      <SessionWatcher expiresAt={user.session.expiresAt} idleSeconds={user.session.idleTimeoutSeconds ?? 600} />

      <h2>Recent sign-in activity</h2>
      {user.recentEvents.length === 0 ? (
        <p className="muted">No activity recorded yet.</p>
      ) : (
        <div className="table-wrap">
          <table className="events">
            <thead><tr><th>Event</th><th>Result</th><th>IP address</th><th>When</th></tr></thead>
            <tbody>{user.recentEvents.slice(0, 10).map((e, i) => <EventRow key={i} event={e} />)}</tbody>
          </table>
        </div>
      )}
      <p className="muted small">Don&apos;t recognise something? Use &ldquo;Sign out everywhere&rdquo; on your ZeroID account and reset your password.</p>

      <h2>Security</h2>
      <p className="muted small">Recovery codes remaining: <strong className={(user.recoveryCodesRemaining ?? 0) <= 2 ? 'error' : ''}>{user.recoveryCodesRemaining ?? 0}</strong> of 10.
        Recovery codes, authenticator and sessions are managed on ZeroID.</p>
      {user.accountUrl && /^https?:\/\//.test(user.accountUrl) && <a className="link-button" href={user.accountUrl}>Manage your ZeroID security →</a>}

      <form method="post" action="/auth/logout"><button>Sign out of Acme</button></form>
    </section>
  );
}
