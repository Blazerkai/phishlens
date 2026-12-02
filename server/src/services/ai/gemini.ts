import type { AiSummary, InvestigationDetail } from '@phishlens/shared';
import type { AiSummarizer } from './index.js';
import { buildEvidencePrompt, enforceCitations, SYSTEM_PROMPT } from './evidencePrompt.js';
import { logger } from '../../lib/logger.js';

const ENDPOINT = 'https://generativelanguage.googleapis.com/v1beta/models';

interface GeminiResponse {
  candidates?: { content?: { parts?: { text?: string }[] }; finishReason?: string }[];
  promptFeedback?: { blockReason?: string };
  modelVersion?: string;
  error?: { message?: string; status?: string };
}

/**
 * Google Gemini narrative over the same structured evidence the Anthropic
 * provider uses. The key travels in the x-goog-api-key header (never in the URL,
 * so it cannot end up in logs or proxies' access logs) and is never logged.
 */
export function geminiSummarizer(opts: { apiKey: string; model: string; timeoutMs?: number; fetchImpl?: typeof fetch; retries?: number; retryDelayMs?: number }): AiSummarizer {
  const doFetch = opts.fetchImpl ?? fetch;
  const model = opts.model.replace(/^models\//, '');
  return {
    available: true,
    provider: 'gemini',
    async summarize(d: InvestigationDetail): Promise<AiSummary> {
      const generatedAt = new Date().toISOString();
      const { user, index } = buildEvidencePrompt(d);
      const fail = (reason: string): AiSummary => ({ status: 'failed', reason, provider: 'gemini', model, generatedAt });
      let res!: Response;
      for (let attempt = 0; ; attempt++) {
      try {
        res = await doFetch(`${ENDPOINT}/${encodeURIComponent(model)}:generateContent`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-goog-api-key': opts.apiKey },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
            contents: [{ role: 'user', parts: [{ text: user }] }],
            generationConfig: { temperature: 0.2, maxOutputTokens: 4096 },
          }),
          signal: AbortSignal.timeout(opts.timeoutMs ?? 60_000),
        });
      } catch (err) {
        logger.warn('ai summary failed', { id: d.id, provider: 'gemini', error: (err as Error).name });
        return fail((err as Error).name === 'TimeoutError' ? 'The Gemini request timed out.' : 'Could not reach the Gemini API.');
      }
      // 500/503: Google's model is temporarily overloaded; retry with backoff before giving up.
      if ((res.status === 503 || res.status === 500) && attempt < (opts.retries ?? 2)) {
        await new Promise((r) => setTimeout(r, (opts.retryDelayMs ?? 1500) * (attempt + 1)));
        continue;
      }
      break;
      }

      let body: GeminiResponse = {};
      try {
        body = (await res.json()) as GeminiResponse;
      } catch {
        /* non-JSON error page */
      }
      if (!res.ok) {
        logger.warn('ai summary failed', { id: d.id, provider: 'gemini', status: res.status });
        if (res.status === 400 && /api key/i.test(body.error?.message ?? '')) return fail('Gemini rejected the API key (check GEMINI_API_KEY).');
        if (res.status === 401 || res.status === 403) return fail('Gemini rejected the credentials (check GEMINI_API_KEY and that the Generative Language API is enabled).');
        if (res.status === 404) return fail(`Gemini model "${model}" was not found (check AI_MODEL).`);
        if (res.status === 429) return fail('Gemini rate limit or quota reached; try again later.');
        if (res.status === 503 || res.status === 500) return fail('Gemini is temporarily overloaded (HTTP ' + res.status + '); try again in a minute.');
        return fail(`Gemini API error (HTTP ${res.status}).`);
      }
      if (body.promptFeedback?.blockReason) return { ...fail(`Gemini blocked the request (${body.promptFeedback.blockReason}).`) };
      const cand = body.candidates?.[0];
      const raw = (cand?.content?.parts ?? []).map((p) => p.text ?? '').join(' ').trim();
      if (!raw) return fail(`Gemini returned no text${cand?.finishReason ? ` (finish reason ${cand.finishReason})` : ''}.`);
      const { text, cited, removed } = enforceCitations(raw, index);
      if (!text) return fail('The model response contained no sentences with valid evidence citations.');
      return { status: 'completed', provider: 'gemini', model: body.modelVersion ?? model, text, citedIndicatorIds: cited, uncitedClaimsRemoved: removed, generatedAt };
    },
  };
}
