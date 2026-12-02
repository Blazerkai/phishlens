import { MailCheck, MailWarning, ShieldAlert, ShieldQuestion, Trash2 } from 'lucide-react';
import type { ClassificationLabel, Indicator, MailLinkClassification } from '@phishlens/shared';
import { cx, Panel } from './ui';

const LABEL: Record<ClassificationLabel, string> = { legitimate: 'Legitimate', spam: 'Spam', phishing: 'Phishing', suspicious: 'Suspicious', unclear: 'Unclear' };
const TONE: Record<ClassificationLabel, string> = {
  legitimate: 'text-v-benign border-v-benign/40 bg-v-benign/10',
  spam: 'text-sev-medium border-sev-medium/40 bg-sev-medium/10',
  phishing: 'text-sev-critical border-sev-critical/50 bg-sev-critical/10',
  suspicious: 'text-sev-high border-sev-high/45 bg-sev-high/10',
  unclear: 'text-dim border-line-strong bg-hover',
};
const ICON = { legitimate: MailCheck, spam: Trash2, phishing: ShieldAlert, suspicious: MailWarning, unclear: ShieldQuestion } as const;

/** Legitimate / spam / phishing classification of the investigated mail or link. */
export function ClassificationPanel({ c, indicators }: { c: MailLinkClassification; indicators: Indicator[] }) {
  const Icon = ICON[c.label];
  const byId = new Map(indicators.map((i) => [i.id, i]));
  return (
    <Panel title={`Mail / link classification`}>
      <div className="flex flex-wrap items-center gap-3">
        <span className={cx('inline-flex items-center gap-2 rounded-md border px-3 py-1.5 text-[15px] font-semibold tracking-wide', TONE[c.label])}>
          <Icon size={16} /> {LABEL[c.label]}
        </span>
        <span className="text-[12px] text-dim">
          {c.subject} · {c.confidence} confidence
        </span>
      </div>
      <p className="mt-3 text-[13px] leading-relaxed">{c.summary}</p>
      {c.reasons.length > 0 && (
        <ul className="mt-3 space-y-1.5 text-[12.5px] text-dim">
          {c.reasons.map((r, n) => (
            <li key={n} title={r.indicatorIds.map((id) => byId.get(id)?.evidence ?? '').filter(Boolean).join('\n')}>
              • {r.text}
            </li>
          ))}
        </ul>
      )}
      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-faint">
        <span>Phishing signals: {c.signals.phishing.length}</span>
        <span>Spam signals: {c.signals.spam.length}</span>
        <span>Legitimacy signals: {c.signals.legitimate.length}</span>
      </div>
      <p className="mt-2 text-[11px] text-faint">Derived deterministically from the indicators and the verdict; it never contradicts the verdict. "Legitimate" is not a guarantee.</p>
    </Panel>
  );
}
