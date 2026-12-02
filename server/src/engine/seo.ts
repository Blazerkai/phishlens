import type { InvestigationArtifacts, ReputationObservation, SeoRank } from '@phishlens/shared';

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

function fromObservation(o: ReputationObservation): SeoRank {
  const base = { domain: o.subject, provider: 'tranco' as const, dataDate: o.dataDate };
  const d = o.details;
  switch (o.status) {
    case 'popular':
    case 'not_popular': {
      const days = num(d.daysRanked) ?? 0;
      if (days === 0) return { ...base, status: 'unranked', rank: null, bestRank: null, daysRanked: 0, stale: false, note: 'Not in the Tranco top 1 million during the last 30 days' };
      return { ...base, status: 'ranked', rank: num(d.latestRank), bestRank: num(d.bestRank), daysRanked: days, stale: false };
    }
    case 'stale':
      return { ...base, status: 'ranked', rank: num(d.latestRank), bestRank: num(d.bestRank), daysRanked: num(d.daysRanked), stale: true, note: o.summary };
    case 'unavailable':
      return { ...base, status: 'unavailable', rank: null, bestRank: null, daysRanked: null, stale: false, note: 'Ranking lookup is disabled (TRANCO_ENABLED=false)' };
    default:
      return { ...base, status: 'unavailable', rank: null, bestRank: null, daysRanked: null, stale: false, note: o.summary };
  }
}

/**
 * Picks the ranking shown in the investigations list. Reputation targets are
 * collected in priority order (the submitted subject first), so the first
 * Tranco observation describes the main subject. Returns null when no ranking
 * lookup was attempted (no domain, or network probes off).
 */
export function deriveSeoRank(a: Pick<InvestigationArtifacts, 'reputation'>): SeoRank | null {
  const obs = (a.reputation ?? []).filter((o) => o.provider === 'tranco');
  const first = obs[0];
  return first ? fromObservation(first) : null;
}
