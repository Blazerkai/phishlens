import type { AiSummary, InvestigationDetail } from '@phishlens/shared';
import type { AppConfig } from '../../config/index.js';
import { anthropicSummarizer } from './anthropic.js';
import { geminiSummarizer } from './gemini.js';

/**
 * Optional narrative layer over already-collected evidence.
 * It never produces indicators or verdicts; the deterministic engine does.
 */
export interface AiSummarizer {
  readonly available: boolean;
  readonly provider: string;
  summarize(d: InvestigationDetail): Promise<AiSummary>;
}

export function disabledSummarizer(reason: string): AiSummarizer {
  return {
    available: false,
    provider: 'none',
    async summarize() {
      return { status: 'unavailable', reason, generatedAt: new Date().toISOString() };
    },
  };
}

export function createSummarizer(config: AppConfig): AiSummarizer {
  if (config.ai.provider === 'gemini') {
    if (!config.ai.geminiApiKey) return disabledSummarizer('AI_PROVIDER=gemini but GEMINI_API_KEY is not set. Add it to server/.env and restart the server.');
    return geminiSummarizer({ apiKey: config.ai.geminiApiKey, model: config.ai.model });
  }
  if (config.ai.provider === 'anthropic') return anthropicSummarizer({ apiKey: config.ai.anthropicApiKey, model: config.ai.model });
  return disabledSummarizer('AI summaries are disabled (AI_PROVIDER=none). Set AI_PROVIDER=gemini and GEMINI_API_KEY in server/.env to enable them. The investigation is complete without them.');
}
