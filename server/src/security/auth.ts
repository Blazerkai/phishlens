import { createHash, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const digest = (s: string) => createHash('sha256').update(s, 'utf8').digest();

/**
 * Single shared-password gate (HTTP Basic) for internet-facing deployments.
 * Covers the UI, the API and reports; only the health check is open so the
 * hosting platform can probe it. Comparison is constant-time on SHA-256 digests.
 * Basic credentials are only safe over HTTPS, which the hosting proxy provides.
 */
export function basicAuth(opts: { username: string; password: string; realm?: string }) {
  const user = digest(opts.username);
  const pass = digest(opts.password);
  const realm = (opts.realm ?? 'PhishLens').replace(/"/g, '');
  return (req: Request, res: Response, next: NextFunction) => {
    if (req.path === '/api/health') return next();
    const header = req.headers.authorization ?? '';
    const m = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header);
    if (m) {
      const decoded = Buffer.from(m[1]!, 'base64').toString('utf8');
      const i = decoded.indexOf(':');
      if (i >= 0) {
        const okUser = timingSafeEqual(digest(decoded.slice(0, i)), user);
        const okPass = timingSafeEqual(digest(decoded.slice(i + 1)), pass);
        if (okUser && okPass) return next();
      }
    }
    res.setHeader('WWW-Authenticate', `Basic realm="${realm}", charset="UTF-8"`);
    res.status(401).json({ error: 'unauthorized', message: 'Sign in required' });
  };
}
