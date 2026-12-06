import { loadConfig } from './config/index.js';
import { createRuntime } from './bootstrap.js';
import { logger } from './lib/logger.js';

const config = loadConfig();
// PhishLens has no user accounts: never expose it to a network without the password gate.
if (config.publicBind && !config.auth) {
  logger.error('refusing to start: HOST is not loopback but APP_PASSWORD is not set. Set APP_PASSWORD (12+ characters) or bind to 127.0.0.1.');
  process.exit(1);
}
const { db, ai, app, reputation, purge } = createRuntime(config);
const purgeTimer = setInterval(purge, 6 * 3_600_000);
purgeTimer.unref();

const server = app.listen(config.port, config.host, () => {
  logger.info('PhishLens API listening', {
    url: `http://${config.host}:${config.port}`,
    database: config.databasePath,
    networkProbes: config.network.probesEnabled,
    rdap: config.network.rdapEnabled,
    retainRawContent: config.retention.retainRawContent,
    ai: ai.available ? ai.provider : 'disabled',
    reputation: reputation.providers.filter((p) => p.configured).map((p) => p.id),
  });
});
server.requestTimeout = 30_000;
server.headersTimeout = 15_000;

const shutdown = (signal: string) => {
  logger.info('shutting down', { signal });
  server.close(() => {
    db.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
