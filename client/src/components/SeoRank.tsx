import type { SeoRank } from '@phishlens/shared';
import { rankLabel } from '../lib/format';
import { cx } from './ui';

/**
 * Domain popularity (Tranco list) shown as the "SEO rank" column. Absence of a
 * rank is neutral: new and small sites are legitimately unranked.
 */
export function SeoRankBadge({ seo }: { seo: SeoRank | null | undefined }) {
  if (!seo) return <span className="text-faint">—</span>;
  if (seo.status === 'unavailable') return <span className="text-faint" title={seo.note ?? 'Ranking could not be looked up'}>n/a</span>;
  if (seo.status === 'unranked' || seo.rank === null) {
    return <span className="text-[12px] text-dim" title={`${seo.domain}: ${seo.note ?? 'not in the Tranco top 1 million'}`}>Unranked</span>;
  }
  const tier = seo.rank <= 10_000 ? 'text-v-benign' : seo.rank <= 200_000 ? 'text-fg' : 'text-dim';
  return (
    <span className="flex flex-col leading-tight" title={`${seo.domain} · Tranco rank ${seo.rank.toLocaleString('en-US')} on ${seo.dataDate?.slice(0, 10) ?? 'latest list'}${seo.bestRank !== null ? ` (best in 30 days: ${seo.bestRank.toLocaleString('en-US')})` : ''}${seo.stale ? ' · data is stale' : ''}`}>
      <span className={cx('tabular-nums font-medium', tier)}>{rankLabel(seo.rank)}{seo.stale && <span className="ml-1 text-[10px] text-faint">stale</span>}</span>
      <span className="mono max-w-[140px] truncate text-[10.5px] text-faint">{seo.domain}</span>
    </span>
  );
}
