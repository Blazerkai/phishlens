import { describe, expect, it } from 'vitest';
import type { Indicator, InvestigationDetail, RiskAssessment } from '@phishlens/shared';
import { classify } from '../../src/engine/classification.js';
import { geminiSummarizer } from '../../src/services/ai/gemini.js';
import { createSummarizer } from '../../src/services/ai/index.js';
import { loadConfig } from '../../src/config/index.js';
import { scenario } from '../scenario.js';

let n = 0;
const ind = (code: string, severity: Indicator['severity'], polarity: Indicator['polarity'] = severity === 'info' ? 'neutral' : 'risk'): Indicator => ({
  id: `i${++n}`, code, category: 'MESSAGE_CONTENT', title: code, description: 'd', severity, confidence: 0.6, polarity, evidence: 'e', source: 's', provenance: 'analysis', analyzer: 'x', timestamp: '2026-01-01T00:00:00Z',
});
const assess = (verdict: RiskAssessment['verdict']): RiskAssessment => ({ verdict, score: 0, summary: '', rationale: [], contributions: [], benignSignals: [], coverage: { completed: [], unavailable: [], failed: [] }, limitations: [] }) as unknown as RiskAssessment;

describe('mail / link classification', () => {
  it('calls high-risk credential theft phishing', () => {
    const c = classify({ indicators: [ind('CORR_LOOKALIKE_CREDENTIAL_HARVEST', 'critical'), ind('MESSAGE_SPAM_PROMOTIONAL', 'info')], assessment: assess('high_risk'), inputTypes: ['message', 'headers'] })!;
    expect(c.label).toBe('phishing');
    expect(c.confidence).toBe('high');
    expect(c.subject).toBe('mail');
  });
  it('calls scam offers spam, even without phishing evidence', () => {
    const c = classify({ indicators: [ind('MESSAGE_SPAM_SCAM_OFFER', 'info'), ind('MESSAGE_GENERIC_GREETING', 'low')], assessment: assess('inconclusive'), inputTypes: ['message'] })!;
    expect(c.label).toBe('spam');
  });
  it('calls authenticated newsletters legitimate bulk mail, not spam', () => {
    const c = classify({ indicators: [ind('MESSAGE_SPAM_BULK_FOOTER', 'info'), ind('MESSAGE_SPAM_PROMOTIONAL', 'info'), ind('EMAIL_DMARC_PASS', 'info', 'benign')], assessment: assess('inconclusive'), inputTypes: ['headers', 'message'] })!;
    expect(c.label).toBe('legitimate');
  });
  it('calls unauthenticated promotional mail spam', () => {
    const c = classify({ indicators: [ind('MESSAGE_SPAM_PROMOTIONAL', 'info'), ind('EMAIL_SPF_FAIL', 'medium')], assessment: assess('suspicious'), inputTypes: ['headers', 'message'] })!;
    expect(c.label).toBe('spam');
    expect(c.confidence).toBe('high');
  });
  it('never calls a benign verdict phishing or a high-risk verdict legitimate', () => {
    expect(classify({ indicators: [ind('TRANSPORT_HSTS', 'info', 'benign')], assessment: assess('benign'), inputTypes: ['url'] })!.label).toBe('legitimate');
    expect(classify({ indicators: [ind('URL_IP_HOST', 'medium')], assessment: assess('high_risk'), inputTypes: ['url'] })!.label).toBe('phishing');
  });
  it('says unclear when there is no evidence either way', () => {
    const c = classify({ indicators: [], assessment: assess('inconclusive'), inputTypes: ['domain'] })!;
    expect(c.label).toBe('unclear');
    expect(c.subject).toBe('domain');
  });
  it('returns null before an assessment exists', () => {
    expect(classify({ indicators: [], assessment: null, inputTypes: ['url'] })).toBeNull();
  });
});

describe('end-to-end classification of messages', () => {
  it('spam vs phishing', async () => {
    const spam = await scenario({ message: 'Dear customer, LIMITED TIME OFFER: 70% off replica watches! Work from home and earn $500 per day. Unsubscribe here.' }, {});
    expect(spam.codes).toEqual(expect.arrayContaining(['MESSAGE_SPAM_SCAM_OFFER', 'MESSAGE_SPAM_PROMOTIONAL', 'MESSAGE_SPAM_BULK_FOOTER']));
    expect(classify({ indicators: spam.indicators, assessment: spam.assessment, inputTypes: ['message'] })!.label).toBe('spam');

    const phish = await scenario(
      { message: 'Your PayPal account has been suspended. Verify your password within 24 hours or your account will be closed: <a href="http://paypa1-login.example/verify">https://www.paypal.com/verify</a>' },
      {},
    );
    expect(classify({ indicators: phish.indicators, assessment: phish.assessment, inputTypes: ['message'] })!.label).toMatch(/phishing|suspicious/);
  });
});

describe('Gemini provider', () => {
  const detail = {
    id: 'x', inputTypes: ['url'], createdAt: '2026-01-01T00:00:00Z',
    assessment: { verdict: 'high_risk', score: 80, rationale: ['r'], coverage: { unavailable: [], failed: [], completed: [] } },
    indicators: [{ id: 'id-1', severity: 'high', polarity: 'risk', category: 'LINK', title: 'Mismatch', description: 'd', evidence: 'e', source: 's', confidence: 0.8 }],
    classification: { label: 'phishing', summary: 's' },
  } as unknown as InvestigationDetail;

  const fakeFetch = (status: number, body: unknown, calls: { url: string; init: RequestInit }[] = []) =>
    (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;

  it('sends the key in a header (never the URL) and enforces citations', async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const ai = geminiSummarizer({ apiKey: 'SECRET', model: 'gemini-2.5-flash', fetchImpl: fakeFetch(200, { candidates: [{ content: { parts: [{ text: 'The link text hides its destination [1]. Uncited claim.' }] } }], modelVersion: 'gemini-2.5-flash' }, calls) });
    const r = await ai.summarize(detail);
    expect(r.status).toBe('completed');
    expect(r.text).toBe('The link text hides its destination [1].');
    expect(r.uncitedClaimsRemoved).toBe(1);
    expect(calls[0]!.url).toBe('https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent');
    expect(calls[0]!.url).not.toContain('SECRET');
    expect((calls[0]!.init.headers as Record<string, string>)['x-goog-api-key']).toBe('SECRET');
    expect(String(calls[0]!.init.body)).toContain('untrusted data');
  });

  it('explains key, model and quota errors', async () => {
    const mk = (s: number, b: unknown = {}) => geminiSummarizer({ apiKey: 'k', model: 'nope', fetchImpl: fakeFetch(s, b) }).summarize(detail);
    expect((await mk(400, { error: { message: 'API key not valid. Please pass a valid API key.' } })).reason).toMatch(/GEMINI_API_KEY/);
    expect((await mk(403)).reason).toMatch(/credentials/);
    expect((await mk(404)).reason).toMatch(/AI_MODEL/);
    expect((await mk(429)).reason).toMatch(/quota/);
  });

  it('retries when Gemini is overloaded', async () => {
    let calls = 0;
    const flaky = (async () => {
      calls++;
      return calls < 3
        ? new Response('{}', { status: 503 })
        : new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: 'Mismatch found [1].' }] } }] }), { status: 200 });
    }) as unknown as typeof fetch;
    const r = await geminiSummarizer({ apiKey: 'k', model: 'm', fetchImpl: flaky, retryDelayMs: 1 }).summarize(detail);
    expect(r.status).toBe('completed');
    expect(calls).toBe(3);
    const down = await geminiSummarizer({ apiKey: 'k', model: 'm', fetchImpl: fakeFetch(503, {}), retryDelayMs: 1 }).summarize(detail);
    expect(down.reason).toMatch(/overloaded/);
  });

  it('reports blocked or empty responses as failed', async () => {
    const blocked = await geminiSummarizer({ apiKey: 'k', model: 'm', fetchImpl: fakeFetch(200, { promptFeedback: { blockReason: 'SAFETY' } }) }).summarize(detail);
    expect(blocked).toMatchObject({ status: 'failed', provider: 'gemini' });
    const empty = await geminiSummarizer({ apiKey: 'k', model: 'm', fetchImpl: fakeFetch(200, { candidates: [{ finishReason: 'MAX_TOKENS' }] }) }).summarize(detail);
    expect(empty.reason).toMatch(/MAX_TOKENS/);
  });

  it('is selected by AI_PROVIDER=gemini and disabled without a key', () => {
    const base = loadConfig({ NODE_ENV: 'test', AI_PROVIDER: 'gemini', GEMINI_API_KEY: 'k' } as NodeJS.ProcessEnv);
    expect(base.ai.model).toBe('gemini-3.5-flash-lite');
    expect(createSummarizer(base)).toMatchObject({ available: true, provider: 'gemini' });
    const noKey = loadConfig({ NODE_ENV: 'test', AI_PROVIDER: 'gemini' } as NodeJS.ProcessEnv);
    expect(createSummarizer(noKey).available).toBe(false);
  });
});
