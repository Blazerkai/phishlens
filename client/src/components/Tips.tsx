import { Lightbulb } from 'lucide-react';
import type { ImprovementTip } from '@phishlens/shared';
import { cx, Panel } from './ui';

const PRIORITY = { high: 'text-sev-high border-sev-high/45', medium: 'text-sev-medium border-sev-medium/40', low: 'text-dim border-line-strong' } as const;
const AREA: Record<ImprovementTip['area'], string> = { safety: 'Safety', email: 'Email', transport: 'HTTPS / TLS', security: 'Security', seo: 'SEO', registration: 'Domain' };

function TipList({ tips }: { tips: ImprovementTip[] }) {
  return (
    <ul className="space-y-2.5">
      {tips.map((t) => (
        <li key={t.title} className="grid grid-cols-[62px_minmax(0,1fr)] gap-3">
          <span className={cx('mt-0.5 h-fit rounded border px-1.5 py-0.5 text-center text-[10px] font-semibold uppercase tracking-wider', PRIORITY[t.priority])}>{t.priority}</span>
          <div>
            <div className="text-[13px] font-medium">
              {t.title} <span className="ml-1 text-[11px] font-normal text-faint">{AREA[t.area]}</span>
            </div>
            <p className="text-[12.5px] leading-relaxed text-dim">{t.detail}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

/** "Tips to improve": what the reader should do, and what the site/domain owner can fix. */
export function TipsPanel({ tips }: { tips: ImprovementTip[] }) {
  const reader = tips.filter((t) => t.audience === 'reader');
  const owner = tips.filter((t) => t.audience === 'owner');
  return (
    <Panel title={<span className="inline-flex items-center gap-1.5"><Lightbulb size={13} /> Tips to improve</span>}>
      {reader.length > 0 && (
        <div>
          <div className="label mb-2">For the recipient / visitor</div>
          <TipList tips={reader} />
        </div>
      )}
      {owner.length > 0 && (
        <div className={reader.length ? 'mt-5' : ''}>
          <div className="label mb-2">For the site and domain owner</div>
          <TipList tips={owner} />
        </div>
      )}
      {owner.length === 0 && reader.length > 0 && <p className="mt-4 text-[11.5px] text-faint">No owner-side fixes: either nothing was found, or the site is classified as phishing (there is nothing to improve about a credential-harvesting page).</p>}
    </Panel>
  );
}
