import type { Metadata } from 'next';
import './style.css';
// Render every page per request so Next.js can stamp the per-request CSP nonce
// (from middleware.ts) onto its scripts. Static pre-rendered pages have no
// nonce, and the browser would block all their JavaScript.
export const dynamic = 'force-dynamic';
export const metadata: Metadata = { title: 'Acme Records · client portal', description: 'Example customer portal that signs users in with ZeroID' };
export default function Layout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body><header className="top"><a href="/" className="brand">▲ Acme Records</a><span className="tag">Example ZeroID client</span></header><main>{children}</main><footer>Sign-in by ZeroID · CSC 327 demo client</footer></body></html>;
}
