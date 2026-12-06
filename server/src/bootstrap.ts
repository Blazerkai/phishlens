import type { AppConfig } from './config/index.js';
import { initDatabase } from './database/index.js';
import { createNetworkServices } from './services/network/index.js';
import { InvestigationService } from './services/investigationService.js';
import { createSummarizer } from './services/ai/index.js';
import { createReputationService } from './services/reputation/index.js';
import { createProviders } from './services/reputation/providers.js';
import { createApp } from './app.js';
import { logger } from './lib/logger.js';

/** Wires the database, services and Express app. Shared by the long-running server and the Vercel function. */
export function createRuntime(config: AppConfig) {
  const { db, repo } = initDatabase(config);

  const interrupted = repo.failInterrupted();
  if (interrupted) logger.warn('marked interrupted investigations as failed', { count: interrupted });

  const purge = () => {
    repo.purgeReputationCache(30);
    const removed = repo.purgeOlderThan(config.retention.days);
    if (removed) logger.info('retention purge', { removed, days: config.retention.days });
  };
  purge();

  const network = createNetworkServices(config.network);
  const reputation = createReputationService({
    providers: createProviders(config.reputation),
    http: network.http,
    cache: repo.reputationCache(),
    timeoutMs: config.reputation.timeoutMs,
    cacheTtlHours: config.reputation.cacheTtlHours,
  });
  const service = new InvestigationService({ config, repo, services: { ...network, reputation } });
  const ai = createSummarizer(config);
  const app = createApp({ config, repo, service, ai, reputationProviders: reputation.providers });
  return { db, repo, service, ai, app, reputation, purge };
}
