// Server-side client for ZeroID's internal API (Saphal — integration).
//
// Every call is HTTPS with MUTUAL TLS: the portal proves who it is with its
// own client certificate from the ZeroID private CA, and only trusts a
// server certificate signed by that same CA. The Go service then maps the
// certificate to the registered "portal" party and checks its IP allowlist.
// Import only from server code (route handlers, server components).
import { readFileSync } from 'node:fs';
import https from 'node:https';
import path from 'node:path';

export type Upstream = { status: number; contentType: string; setCookies: string[]; retryAfter: string | null; body: string };

const MAX_RESPONSE_BYTES = 64 * 1024;
let agent: https.Agent | null = null;

function mtlsAgent(): https.Agent {
  if (agent) return agent;
  const { ZEROID_CA_CERT: ca, ZEROID_CLIENT_CERT: cert, ZEROID_CLIENT_KEY: key } = process.env;
  if (!ca || !cert || !key) throw new Error('ZeroID mTLS is not configured (ZEROID_CA_CERT, ZEROID_CLIENT_CERT, ZEROID_CLIENT_KEY)');
  agent = new https.Agent({
    ca: readFileSync(path.resolve(ca)),          // trust ONLY our private CA
    cert: readFileSync(path.resolve(cert)),
    key: readFileSync(path.resolve(key)),
    minVersion: 'TLSv1.3',
    rejectUnauthorized: true,
    keepAlive: true,
  });
  return agent;
}

export function backendURL(apiPath: string): URL {
  const base = process.env.ZEROID_API_URL;
  if (!base) throw new Error('ZEROID_API_URL is not set');
  const url = new URL(apiPath, base);
  if (url.protocol !== 'https:') throw new Error('ZEROID_API_URL must be https:// (mTLS)');
  return url;
}

/** Sends one request to the identity service over mTLS. Never follows redirects. */
export function zeroidRequest(method: 'GET' | 'POST', apiPath: string, headers: Record<string, string>, body?: string, timeoutMs = 10_000): Promise<Upstream> {
  const url = backendURL(apiPath);
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method, agent: mtlsAgent(), headers: { ...headers, ...(body !== undefined ? { 'Content-Length': String(Buffer.byteLength(body)) } : {}) }, timeout: timeoutMs }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (c: Buffer) => {
        size += c.length;
        if (size > MAX_RESPONSE_BYTES) { req.destroy(new Error('identity service response too large')); return; }
        chunks.push(c);
      });
      res.on('end', () => {
        const sc = res.headers['set-cookie'];
        const ra = res.headers['retry-after'];
        resolve({
          status: res.statusCode ?? 502,
          contentType: String(res.headers['content-type'] ?? ''),
          setCookies: Array.isArray(sc) ? sc : sc ? [sc] : [],
          retryAfter: typeof ra === 'string' ? ra : null,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('identity service timeout')));
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

/** Headers describing the end user that the portal relays to ZeroID (for
 *  its audit log). Browser cookies are NEVER forwarded: ZeroID's cookies live
 *  on ZeroID's own origin and this app never sees them. */
export function relayHeaders(h: Headers): Record<string, string> {
  const out: Record<string, string> = { Accept: 'application/json' };
  const ip = h.get('x-zeroid-client-ip'); if (ip) out['X-ZeroID-Client-IP'] = ip;
  const ua = h.get('user-agent'); if (ua) out['User-Agent'] = ua.slice(0, 512);
  return out;
}
