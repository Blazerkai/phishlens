import type { IncomingMessage, ServerResponse } from 'node:http';
import { loadConfig } from './config/index.js';
import { createRuntime } from './bootstrap.js';
import { logger } from './lib/logger.js';

/**
 * Vercel serverless entry. One function serves the API and the SPA shell (so the
 * password gate covers both); hashed assets come from Vercel's CDN.
 *
 * Storage is SQLite in /tmp: it lasts only as long as the function instance.
 */
process.env.NODE_ENV ??= 'production';
process.env.TRUST_PROXY ??= 'true';
process.env.DATABASE_PATH ??= '/tmp/phishlens.db';

type Handler = (req: IncomingMessage, res: ServerResponse) => void;

let handler: Handler;
try {
  const config = loadConfig();
  if (!config.auth) {
    // Same rule as the standalone server: never serve PhishLens publicly without the password gate.
    handler = (_req, res) => {
      res.statusCode = 503;
      res.setHeader('content-type', 'text/plain; charset=utf-8');
      res.end('PhishLens is not configured: set APP_PASSWORD (12+ characters) in the Vercel project environment variables, then redeploy.');
    };
  } else {
    const { app, service } = createRuntime(config);
    handler = (req, res) => {
      // Investigations run after the 202 response; keep the instance alive until the queue drains.
      res.on('finish', () => waitUntil(service.idle()));
      app(req as never, res as never);
    };
  }
} catch (err) {
  const message = (err as Error).message;
  logger.error('startup failed', { error: message });
  handler = (_req, res) => {
    res.statusCode = 500;
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end(`PhishLens failed to start: ${message}`);
  };
}

/** Vercel's request context (what @vercel/functions' waitUntil uses). No-op elsewhere. */
function waitUntil(p: Promise<unknown>) {
  const ctx = (globalThis as Record<symbol, { get?: () => { waitUntil?: (p: Promise<unknown>) => void } } | undefined>)[
    Symbol.for('@vercel/request-context')
  ];
  ctx?.get?.()?.waitUntil?.(p.catch(() => undefined));
}

export default function phishlens(req: IncomingMessage, res: ServerResponse) {
  handler(req, res);
}
