import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
  // Pin the workspace root to this app (avoids picking up unrelated lockfiles).
  outputFileTracingRoot: path.dirname(fileURLToPath(import.meta.url)),
  // Baseline headers on EVERY response, including /_next/static assets that
  // middleware.ts skips (the per-request CSP is still set by middleware).
  async headers() {
    return [{
      source: '/:path*',
      headers: [
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'same-origin' },
        { key: 'X-Frame-Options', value: 'DENY' },
      ],
    }];
  },
};
export default nextConfig;
