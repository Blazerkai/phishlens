import type { Brand, CollectionStatus, CrawledPage, SeoSignals, SiteCrawl } from '@phishlens/shared';
import type { HttpResponse, HttpService } from '../../services/network/types.js';
import { assertUrlAllowed, SsrfBlockedError } from '../../security/ssrf.js';
import { extractPage, STATIC_EXT } from './extract.js';

export interface CrawlOptions {
  maxPages: number;
  maxDepth: number;
  concurrency: number;
  budgetMs: number;
  timeoutMs: number;
  maxBodyBytes: number;
  allowedPorts: number[];
  brands: Brand[];
  now?: () => number;
}

const SECURITY_HEADERS = ['content-security-policy', 'strict-transport-security', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy'];
/** Paths that matter most to a phishing investigation are fetched before anything else at the same depth. */
const PRIORITY_PATH = /log-?in|sign-?in|account|verify|secure|auth|password|payment|billing|checkout|update|confirm|wallet|bank|recover|reset|support|admin/i;
const MAX_DISCOVERED = 500;
const MAX_REDIRECTS_PER_PAGE = 3;

const first = (v: string | string[] | undefined): string | null => (Array.isArray(v) ? v[0] ?? null : v ?? null);
const bare = (h: string) => h.toLowerCase().replace(/^www\./, '');

interface QueueItem {
  url: string;
  depth: number;
  priority: number;
  redirects: number;
}

function normalise(u: string): string {
  const x = new URL(u);
  x.hash = '';
  if ((x.protocol === 'http:' && x.port === '80') || (x.protocol === 'https:' && x.port === '443')) x.port = '';
  return x.href;
}

function seoSignals(p: CrawledPage | undefined, hasRobots: boolean, sitemapUrls: number, hasSitemap: boolean): SeoSignals | null {
  if (!p || p.status === null || p.status >= 400) return null;
  const robots = (p.robotsMeta ?? '').toLowerCase();
  const indexable = !/\bnoindex\b/.test(robots);
  const issues: string[] = [];
  if (!p.title) issues.push('Missing <title>');
  else if (p.title.length > 60) issues.push(`Title is ${p.title.length} characters (search results truncate near 60)`);
  else if (p.title.length < 10) issues.push('Title is very short');
  if (!p.metaDescription) issues.push('Missing meta description');
  else if (p.metaDescription.length > 160) issues.push(`Meta description is ${p.metaDescription.length} characters (truncated near 160)`);
  if (p.h1.length === 0) issues.push('No <h1> heading');
  else if (p.h1.length > 1) issues.push(`${p.h1.length} <h1> headings`);
  if (!indexable) issues.push('Page asks search engines not to index it (noindex)');
  if (!p.canonical) issues.push('No canonical URL');
  if (!p.lang) issues.push('No language declared on <html>');
  if (!hasRobots) issues.push('No robots.txt');
  if (!hasSitemap) issues.push('No sitemap.xml');
  return {
    title: p.title,
    titleLength: p.title?.length ?? 0,
    description: p.metaDescription,
    descriptionLength: p.metaDescription?.length ?? 0,
    canonical: p.canonical,
    robotsMeta: p.robotsMeta,
    indexable,
    h1Count: p.h1.length,
    lang: p.lang,
    hasOpenGraph: p.hasOpenGraph,
    hasStructuredData: p.hasStructuredData,
    hasRobotsTxt: hasRobots,
    hasSitemap,
    sitemapUrlCount: sitemapUrls,
    issues,
  };
}

/**
 * Bounded, same-host, read-only crawl. Every request goes through the SSRF
 * policy (checked here and again inside the HTTP service). Links to other hosts
 * are recorded but never followed; redirects are followed only within the host.
 * Scripts are never executed and sub-resources are never fetched.
 */
export async function crawlSite(startUrl: string, http: HttpService, o: CrawlOptions): Promise<SiteCrawl> {
  const now = o.now ?? Date.now;
  const start = new URL(startUrl);
  const origin = start.origin;
  const deadline = now() + o.budgetMs;
  const crawl: SiteCrawl = {
    startUrl,
    origin,
    hostname: start.hostname,
    status: 'completed',
    pages: [],
    pagesDiscovered: 1,
    truncated: false,
    limits: { maxPages: o.maxPages, maxDepth: o.maxDepth, budgetMs: o.budgetMs },
    robotsTxt: { present: false, disallowRules: 0, sitemaps: [] },
    sitemap: { present: false, urlCount: 0 },
    securityTxt: false,
    securityHeaders: [],
    externalHosts: [],
    seo: null,
    crawledAt: new Date(now()).toISOString(),
  };

  const get = async (url: string, maxBytes = o.maxBodyBytes): Promise<{ res: HttpResponse } | { error: string; blocked: boolean }> => {
    try {
      assertUrlAllowed(url, { allowedPorts: o.allowedPorts });
      const remaining = deadline - now();
      if (remaining <= 0) return { error: 'time budget exhausted', blocked: false };
      return { res: await http.request(url, { timeoutMs: Math.min(o.timeoutMs, Math.max(500, remaining)), maxBodyBytes: maxBytes, readBody: true }) };
    } catch (err) {
      return { error: (err as Error).message, blocked: err instanceof SsrfBlockedError };
    }
  };

  // --- Site-level files (fetched alongside the first page) ---------------------
  const siteFiles = (async () => {
    const robots = await get(`${origin}/robots.txt`, 65536);
    let sitemapUrls: string[] = [];
    if ('res' in robots && robots.res.status === 200 && /^text\/|^$/i.test(first(robots.res.headers['content-type'])?.split(';')[0] ?? '')) {
      const body = robots.res.body.toString('utf8');
      if (!/<html/i.test(body.slice(0, 500))) {
        crawl.robotsTxt.present = true;
        crawl.robotsTxt.disallowRules = (body.match(/^\s*disallow\s*:\s*\S/gim) ?? []).length;
        crawl.robotsTxt.sitemaps = [...body.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].map((m) => m[1]!).slice(0, 5);
      }
    }
    const candidates = crawl.robotsTxt.sitemaps.length ? crawl.robotsTxt.sitemaps : [`${origin}/sitemap.xml`];
    for (const sm of candidates.slice(0, 2)) {
      let smUrl: URL;
      try {
        smUrl = new URL(sm, origin);
      } catch {
        continue;
      }
      // Sitemaps are only trusted when hosted on the crawled host.
      if (bare(smUrl.hostname) !== bare(start.hostname)) continue;
      const r = await get(smUrl.href, 524288);
      if (!('res' in r) || r.res.status !== 200) continue;
      const body = r.res.body.toString('utf8');
      if (!/<(?:urlset|sitemapindex)\b/i.test(body)) continue;
      crawl.sitemap.present = true;
      const locs = [...body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]!.replace(/&amp;/g, '&'));
      crawl.sitemap.urlCount += locs.length;
      if (!/<sitemapindex\b/i.test(body)) sitemapUrls = sitemapUrls.concat(locs);
    }
    const sec = await get(`${origin}/.well-known/security.txt`, 16384);
    crawl.securityTxt = 'res' in sec && sec.res.status === 200 && /^\s*contact\s*:/im.test(sec.res.body.toString('utf8'));
    return sitemapUrls;
  })();

  // --- Page queue ----------------------------------------------------------------
  const seen = new Set<string>([normalise(startUrl)]);
  const queue: QueueItem[] = [{ url: normalise(startUrl), depth: 0, priority: 2, redirects: 0 }];
  const externalCount = new Map<string, number>();
  let inFlight = 0;
  // Mutated from concurrent workers; held in one object so control-flow analysis doesn't narrow the fields.
  const first0: { error: { error: string; blocked: boolean } | null; headers: HttpResponse['headers'] | null; pageUrl: string | null } = { error: null, headers: null, pageUrl: null };
  let sitemapQueued = false;

  const enqueue = (url: string, depth: number, redirects = 0) => {
    let n: string;
    try {
      n = normalise(url);
    } catch {
      return;
    }
    const u = new URL(n);
    if (bare(u.hostname) !== bare(start.hostname) || seen.has(n) || seen.size >= MAX_DISCOVERED || STATIC_EXT.test(u.pathname)) return;
    seen.add(n);
    queue.push({ url: n, depth, priority: PRIORITY_PATH.test(u.pathname) ? 1 : 0, redirects });
  };

  const next = (): QueueItem | undefined => {
    if (queue.length === 0) return undefined;
    queue.sort((a, b) => a.depth - b.depth || b.priority - a.priority);
    return queue.shift();
  };

  const worker = async () => {
    for (;;) {
      if (now() >= deadline || crawl.pages.length >= o.maxPages) return;
      const item = next();
      if (!item) {
        if (inFlight === 0) return;
        await new Promise((r) => setTimeout(r, 25));
        continue;
      }
      inFlight++;
      try {
        const r = await get(item.url);
        if (!('res' in r)) {
          if (item.depth === 0 && !first0.error) first0.error = r;
          crawl.pages.push(blankPage(item, null, r.error));
          continue;
        }
        const { res } = r;
        const location = first(res.headers.location);
        if (res.status >= 300 && res.status < 400 && location) {
          let target: URL | null = null;
          try {
            target = new URL(location, item.url);
          } catch {
            /* malformed Location: recorded as a page without a destination */
          }
          if (target && bare(target.hostname) === bare(start.hostname)) {
            if (item.redirects < MAX_REDIRECTS_PER_PAGE) enqueue(target.href, item.depth, item.redirects + 1);
          } else if (target) {
            externalCount.set(target.hostname.toLowerCase(), (externalCount.get(target.hostname.toLowerCase()) ?? 0) + 1);
          }
          if (item.depth === 0 && !first0.headers) first0.headers = res.headers;
          crawl.pages.push({ ...blankPage(item, res.status), contentType: first(res.headers['content-type']) });
          continue;
        }
        const ct = first(res.headers['content-type']);
        const isHtml = !!ct && /html/i.test(ct) && res.body.length > 0;
        const page: CrawledPage = { ...blankPage(item, res.status), contentType: ct, bytes: res.body.length };
        if (isHtml && res.status < 500) {
          const ex = extractPage(res.body.toString('utf8'), item.url, o.brands);
          Object.assign(page, ex.page);
          for (const h of ex.page.externalHosts) externalCount.set(h, (externalCount.get(h) ?? 0) + 1);
          if (item.depth < o.maxDepth) for (const l of ex.links) enqueue(l, item.depth + 1);
        }
        if (!first0.pageUrl && item.depth === 0 && res.status < 400) {
          first0.pageUrl = item.url;
          first0.headers = res.headers;
        }
        crawl.pages.push(page);

        if (!sitemapQueued && item.depth === 0) {
          sitemapQueued = true;
          void siteFiles.then((urls) => {
            for (const u of urls.slice(0, 50)) enqueue(u, Math.min(1, o.maxDepth));
          });
        }
      } finally {
        inFlight--;
      }
    }
  };

  const runWorkers = () => Promise.all(Array.from({ length: o.concurrency }, () => worker())).then(() => undefined);
  await runWorkers();
  const sitemapUrls = await siteFiles;
  // Sitemap URLs that arrived after the workers drained are crawled in a final pass.
  if (crawl.pages.length < o.maxPages && now() < deadline) {
    for (const u of sitemapUrls.slice(0, 50)) enqueue(u, Math.min(1, o.maxDepth));
    if (queue.length) await runWorkers();
  }

  // Concurrent workers can overshoot the page cap by a few in-flight requests.
  if (crawl.pages.length > o.maxPages) crawl.pages.length = o.maxPages;
  crawl.pagesDiscovered = seen.size;
  crawl.truncated = queue.length > 0 || (seen.size > crawl.pages.length && (now() >= deadline || crawl.pages.length >= o.maxPages));
  crawl.pages.sort((a, b) => a.depth - b.depth || a.url.localeCompare(b.url));
  const fetched = crawl.pages.filter((p) => p.status !== null);
  const status: CollectionStatus = fetched.length > 0 ? 'completed' : first0.error?.blocked ? 'blocked' : 'failed';
  crawl.status = status;
  if (status !== 'completed') crawl.reason = first0.error?.error ?? 'No page could be fetched';
  const hdrs = first0.headers;
  crawl.securityHeaders = hdrs ? SECURITY_HEADERS.map((name) => ({ name, value: first(hdrs[name]) })) : [];
  crawl.externalHosts = [...externalCount].map(([host, pages]) => ({ host, pages })).sort((a, b) => b.pages - a.pages).slice(0, 40);
  crawl.seo = seoSignals(crawl.pages.find((p) => p.url === first0.pageUrl) ?? crawl.pages.find((p) => p.depth === 0 && p.status !== null), crawl.robotsTxt.present, crawl.sitemap.urlCount, crawl.sitemap.present);
  return crawl;
}

function blankPage(item: QueueItem, status: number | null, error?: string): CrawledPage {
  return {
    url: item.url,
    depth: item.depth,
    status,
    ...(error ? { error } : {}),
    contentType: null,
    bytes: 0,
    title: null,
    metaDescription: null,
    canonical: null,
    robotsMeta: null,
    lang: null,
    h1: [],
    hasOpenGraph: false,
    hasStructuredData: false,
    forms: [],
    hasPasswordField: false,
    internalLinkCount: 0,
    externalHosts: [],
    iframes: [],
    scriptHosts: [],
    scriptFindings: [],
    downloadLinks: [],
    brandAssetHosts: [],
    textLength: 0,
    brandClaims: [],
    languageSignals: [],
    languageExcerpt: null,
  };
}
