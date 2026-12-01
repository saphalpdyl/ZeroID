// Custom Next.js server (Saphal — integration).
//
// Why: Next.js only fills in X-Forwarded-For when the client did not send
// one, so a browser could claim any IP and dodge per-IP rate limits. This
// server takes the client IP from the TCP socket itself and passes it to the
// app in X-ZeroID-Client-IP, overwriting anything the client sent. The API
// proxy relays that value to the Go service, which trusts it only because
// the request arrives over mTLS from the registered "portal" party.
//
// Optional TLS to browsers: set ZEROID_WEB_TLS_CERT / ZEROID_WEB_TLS_KEY
// (e.g. a server cert from zeroid-ca) to serve https://.
// Behind a trusted reverse proxy, set ZEROID_TRUST_PROXY=true to use the
// right-most X-Forwarded-For entry instead of the socket address.
import { readFileSync } from 'node:fs';
import { createServer as createHttp } from 'node:http';
import { createServer as createHttps } from 'node:https';
import next from 'next';

const dev = process.env.NODE_ENV !== 'production';
const hostname = process.env.HOST || 'localhost';
const port = Number(process.env.PORT || 3000);
const trustProxy = process.env.ZEROID_TRUST_PROXY === 'true';
const tlsCert = process.env.ZEROID_WEB_TLS_CERT;
const tlsKey = process.env.ZEROID_WEB_TLS_KEY;

const app = next({ dev, hostname, port });
const handle = app.getRequestHandler();
await app.prepare();

function clientIP(req) {
  if (trustProxy) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (xff.length) return xff[xff.length - 1];
  }
  return (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

function onRequest(req, res) {
  req.headers['x-zeroid-client-ip'] = clientIP(req);
  if (!trustProxy) delete req.headers['x-forwarded-for'];
  handle(req, res);
}

const server = tlsCert && tlsKey
  ? createHttps({ cert: readFileSync(tlsCert), key: readFileSync(tlsKey), minVersion: 'TLSv1.2' }, onRequest)
  : createHttp(onRequest);
server.headersTimeout = 10_000;
server.requestTimeout = 30_000;
server.listen(port, hostname, () => {
  console.log(`> ZeroID portal on ${tlsCert ? 'https' : 'http'}://${hostname}:${port} (${dev ? 'dev' : 'production'})`);
});
