import { parse } from 'tldts';
import type { SiteCrawl } from '@phishlens/shared';
import type { Analyzer, AnalyzerContext } from '../types.js';
import { crawlSite } from './crawl.js';
import { siteHeuristics } from './heuristics.js';
import { normalizeDomainInput } from '../domain/parseDomain.js';
import { isIpLiteral } from '../../security/ip.js';

interface CrawlTarget {
  url: string;
  /** True when only a bare domain was supplied, so https may need an http fallback. */
  bare: boolean;
}

/**
 * Where to start crawling: the page each followed link finally landed on, and any
 * submitted bare domain. One crawl per host, capped by CRAWL_MAX_SITES.
 */
export function crawlTargets(ctx: AnalyzerContext): CrawlTarget[] {
  const out = new Map<string, CrawlTarget>();
  const add = (url: string, bare: boolean) => {
    try {
      const u = new URL(url);
      const key = u.hostname.toLowerCase().replace(/^www\./, '');
      if (!out.has(key) && (u.protocol === 'http:' || u.protocol === 'https:')) out.set(key, { url: u.href, bare });
    } catch {
      /* not a URL */
    }
  };
  for (const chain of ctx.state.redirects) {
    if (chain.status !== 'completed' || !chain.finalUrl) continue;
    const last = chain.hops[chain.hops.length - 1];
    // A final page that errored is still worth crawling from the site root.
    add(last && last.statusCode && last.statusCode >= 400 ? new URL('/', chain.finalUrl).href : chain.finalUrl, false);
  }
  for (const u of ctx.state.urls) {
    if (u.origin === 'input' && u.valid && u.normalized && (u.scheme === 'http' || u.scheme === 'https')) add(u.normalized, false);
  }
  const d = ctx.input.domain ? normalizeDomainInput(ctx.input.domain) : null;
  if (d && !isIpLiteral(d)) add(`https://${d}/`, true);
  return [...out.values()].slice(0, ctx.settings.network.crawl.maxSites);
}

export const siteCrawlAnalyzer: Analyzer = {
  id: 'sitecrawl',
  label: 'Crawling the site',
  dependsOn: ['url', 'domain', 'redirects'],
  applies: (ctx) => ctx.settings.network.crawl.enabled && crawlTargets(ctx).length > 0,
  async run(ctx) {
    const n = ctx.settings.network;
    if (!n.probesEnabled) return { status: 'unavailable', reason: 'Network probing is disabled (NETWORK_PROBES_ENABLED=false); the site was not crawled.' };

    const opts = {
      maxPages: n.crawl.maxPages,
      maxDepth: n.crawl.maxDepth,
      concurrency: n.crawl.concurrency,
      budgetMs: n.crawl.budgetMs,
      timeoutMs: n.requestTimeoutMs,
      maxBodyBytes: n.crawl.maxBodyBytes,
      allowedPorts: n.allowedPorts,
      brands: ctx.brands,
    };
    const crawls: SiteCrawl[] = await Promise.all(
      crawlTargets(ctx).map(async (t) => {
        let c = await crawlSite(t.url, ctx.services.http, opts);
        if (t.bare && c.status === 'failed' && t.url.startsWith('https:')) {
          const plain = await crawlSite(t.url.replace(/^https:/, 'http:'), ctx.services.http, opts);
          if (plain.status === 'completed') c = plain;
        }
        return c;
      }),
    );

    for (const c of crawls) {
      ctx.state.siteCrawls ??= [];
      ctx.state.siteCrawls.push(c);
      for (const d of siteHeuristics(c, ctx.brands)) ctx.emit(d);
    }
    const done = crawls.filter((c) => c.status === 'completed');
    if (done.length === 0) {
      const allBlocked = crawls.every((c) => c.status === 'blocked');
      return { status: allBlocked ? 'blocked' : 'failed', reason: crawls.map((c) => `${c.hostname}: ${c.reason ?? c.status}`).join('; ') };
    }
    const registrable = (h: string) => parse(h, { allowPrivateDomains: true }).domain ?? h;
    return {
      status: 'completed',
      detail: done.map((c) => `${registrable(c.hostname)}: ${c.pages.filter((p) => p.status !== null).length} pages${c.truncated ? ' (limit reached)' : ''}`).join('; '),
    };
  },
};
