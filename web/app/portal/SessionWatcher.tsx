'use client';
import { useEffect, useState } from 'react';

// Mirrors the server's session limits in the UI (the server is the one that
// enforces them): sign-out after 10 minutes without a server round-trip, and
// a re-login prompt as the 1-hour absolute limit approaches.
export default function SessionWatcher({ expiresAt, idleSeconds }: { expiresAt: string; idleSeconds: number }) {
  const [warning, setWarning] = useState('');

  useEffect(() => {
    const loadedAt = Date.now();
    const hardEnd = new Date(expiresAt).getTime();
    const idleEnd = loadedAt + idleSeconds * 1000;
    const end = Math.min(hardEnd, idleEnd);
    const tick = setInterval(() => {
      const left = end - Date.now();
      if (left <= 0) { window.location.assign('/login?expired=1'); return; }
      if (left <= 60_000) {
        setWarning(hardEnd <= idleEnd
          ? 'Your session reaches its 1-hour limit in under a minute. You will need to sign in again.'
          : 'You will be signed out in under a minute due to inactivity. Reload the page to stay signed in.');
      }
    }, 5_000);
    return () => clearInterval(tick);
  }, [expiresAt, idleSeconds]);

  return warning ? <p role="alert" className="note error">{warning}</p> : null;
}
