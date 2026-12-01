export default function Home() {
  return <section className="panel"><div className="kicker">Example ZeroID customer</div><h1>Acme Records</h1>
    <p className="muted">A mock data-sensitive client portal. Sign-in is handled entirely by ZeroID: password, mandatory authenticator code, and server-side sessions.</p>
    <div className="home-links">
      <a href="/auth/start">Sign in with ZeroID</a>
      <a href="/portal">Go to your records</a>
    </div>
  </section>;
}
