import { describe, expect, it } from 'vitest';
import type { Indicator, MailLinkClassification, SiteCrawl } from '@phishlens/shared';
import { improvementTips } from '../../src/engine/tips.js';

const ind = (code: string): Indicator => ({ id: code, code, category: 'DNS', title: code, description: 'd', severity: 'medium', confidence: 0.5, polarity: 'risk', evidence: 'e', source: 's', provenance: 'network', analyzer: 'x', timestamp: 't' });
const cls = (label: MailLinkClassification['label'], subject: MailLinkClassification['subject'] = 'link'): MailLinkClassification => ({ label, subject, confidence: 'medium', summary: '', reasons: [], signals: { phishing: [], spam: [], legitimate: [] } });
const crawl = { status: 'completed', origin: 'https://shop.example', hostname: 'shop.example', securityTxt: false, securityHeaders: [{ name: 'content-security-policy', value: null }, { name: 'strict-transport-security', value: 'max-age=1' }], seo: { issues: ['Missing meta description', 'No sitemap.xml'] } } as unknown as SiteCrawl;
const art = { siteCrawls: [crawl] } as never;

describe('tips to improve', () => {
  it('gives the owner concrete fixes for DNS, headers, security.txt and SEO', () => {
    const tips = improvementTips({ indicators: [ind('DNS_NO_DMARC'), ind('TLS_EXPIRES_SOON')], artifacts: art, classification: cls('legitimate') });
    const owner = tips.filter((t) => t.audience === 'owner').map((t) => t.title);
    expect(owner).toEqual(expect.arrayContaining(['Publish a DMARC record', 'Renew the TLS certificate soon', 'Add a Content-Security-Policy', 'Publish /.well-known/security.txt', 'Add a meta description', 'Publish a sitemap.xml']));
    expect(owner).not.toContain('Send Strict-Transport-Security'); // already sent
  });
  it('gives no owner advice for a phishing site, and tells the reader what to do', () => {
    const tips = improvementTips({ indicators: [ind('DNS_NO_DMARC')], artifacts: art, classification: cls('phishing', 'mail') });
    expect(tips.every((t) => t.audience === 'reader')).toBe(true);
    expect(tips.map((t) => t.title)).toEqual(expect.arrayContaining(['Do not click, reply, or enter anything', 'Report it', 'If you already entered details, act now']));
  });
  it('lists reader tips first, highest priority first', () => {
    const tips = improvementTips({ indicators: [ind('DNS_NO_SPF')], artifacts: null, classification: cls('spam', 'mail') });
    expect(tips[0]!.audience).toBe('reader');
    const pr = tips.filter((t) => t.audience === 'reader').map((t) => t.priority);
    expect([...pr].sort((a, b) => ['high', 'medium', 'low'].indexOf(a) - ['high', 'medium', 'low'].indexOf(b))).toEqual(pr);
  });
});
