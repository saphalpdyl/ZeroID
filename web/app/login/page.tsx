// Sign-in for the example customer portal: there is no password form here.
// Like a government site sending you to ID.me, the portal sends you to
// ZeroID's own pages and only gets a single-use code back.
export const dynamic = 'force-dynamic';
export const metadata = { title: 'Sign in · Acme Records' };

const MESSAGES: Record<string, { ok: boolean; text: string }> = {
  signedout: { ok: true, text: 'You have been signed out of Acme Records.' },
  expired: { ok: false, text: 'Your session ended (10 minutes idle or 1 hour total). Please sign in again.' },
  cancelled: { ok: false, text: 'Sign-in was cancelled.' },
  state: { ok: false, text: 'That sign-in attempt could not be verified (it may have expired or come from another tab). Please try again.' },
  exchange: { ok: false, text: 'ZeroID did not confirm the sign-in. Please try again.' },
  zeroid: { ok: false, text: 'ZeroID reported a problem with the sign-in request.' },
  unavailable: { ok: false, text: 'ZeroID is unreachable right now. Please try again shortly.' },
};

export default async function Login({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const p = await searchParams;
  const key = typeof p.error === 'string' ? p.error : typeof p.m === 'string' ? p.m : '';
  const note = MESSAGES[key]; // fixed messages only: query values are never echoed
  return <section className="panel"><div className="kicker">Acme Records</div><h1>Sign in</h1>
    <p className="muted">Acme Records uses ZeroID for secure sign-in. You will sign in on ZeroID with your password and authenticator, then come straight back here.</p>
    <a className="zeroid-button" href="/auth/start">◈ Sign in with ZeroID</a>
    {note && <p role="status" className={'note ' + (note.ok ? 'success' : 'error')}>{note.text}</p>}
    <p className="muted small">Acme never sees your password or authenticator codes.</p>
  </section>;
}
