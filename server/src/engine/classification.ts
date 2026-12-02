import type { Indicator, InputType, InvestigationArtifacts, MailLinkClassification, RiskAssessment } from '@phishlens/shared';
import { SEVERITY_ORDER } from './indicators/index.js';

/**
 * Indicators that point at phishing specifically: credential or money theft,
 * impersonation, deceptive links and infrastructure built for it. Generic risk
 * (an old TLS version, a missing SPF record) is deliberately not here.
 */
const PHISHING_PREFIXES = ['CORR_', 'LOOKALIKE_', 'MESSAGE_CREDENTIAL_', 'MESSAGE_PAYMENT_', 'SITE_', 'REPUTATION_LISTED'];
const PHISHING_CODES = new Set([
  'LINK_DISPLAY_MISMATCH',
  'EMAIL_DISPLAY_NAME_SPOOF',
  'EMAIL_DISPLAY_NAME_BRAND',
  'EMAIL_REPLYTO_MISMATCH',
  'EMAIL_DMARC_FAIL',
  'MESSAGE_BRAND_CLAIM',
  'MESSAGE_SE_COMBINATION',
  'MESSAGE_THREAT_ACCOUNT_RESTRICTION',
  'MESSAGE_SECRECY',
  'MESSAGE_HIDDEN_HTML_TEXT',
  'MESSAGE_INVISIBLE_CHARACTERS',
  'PAGE_FORM_OFFSITE',
  'PAGE_SCRIPT_REDIRECT',
  'URL_USERINFO',
  'URL_IP_HOST',
  'URL_OBFUSCATED_IP',
  'URL_BRAND_IN_PATH',
  'URL_RECIPIENT_EMAIL',
  'URL_EXECUTABLE_DOWNLOAD',
  'DOMAIN_MIXED_SCRIPT_IDN',
  'RDAP_NEWLY_REGISTERED',
]);
/** Content typical of unsolicited bulk mail. Neutral spam patterns plus lures that are as much spam as phishing. */
const SPAM_CODES = new Set(['MESSAGE_SPAM_PROMOTIONAL', 'MESSAGE_SPAM_BULK_FOOTER', 'MESSAGE_SPAM_SCAM_OFFER', 'MESSAGE_REWARD_LURE', 'MESSAGE_GENERIC_GREETING', 'URL_SHORTENER']);
/** Spam patterns strong enough to call a message spam even from an authenticated sender. */
const HARD_SPAM = new Set(['MESSAGE_SPAM_SCAM_OFFER', 'MESSAGE_REWARD_LURE']);
const AUTH_FAIL = ['EMAIL_DMARC_FAIL', 'EMAIL_SPF_FAIL', 'EMAIL_SPF_SOFTFAIL', 'EMAIL_DKIM_FAIL', 'EMAIL_NO_AUTH_RESULTS'];
const FREEMAIL = ['EMAIL_ADDRESS_FREEMAIL', 'EMAIL_SENDER_FREEMAIL', 'CORR_FREEMAIL_ORG_CLAIM'];

const isPhishing = (i: Indicator) => i.polarity === 'risk' && (PHISHING_CODES.has(i.code) || PHISHING_PREFIXES.some((p) => i.code.startsWith(p)));
const atLeast = (i: Indicator, s: Indicator['severity']) => SEVERITY_ORDER[i.severity] >= SEVERITY_ORDER[s];
const titles = (xs: Indicator[], n = 3) => xs.slice(0, n).map((i) => i.title).join('; ');

function subjectOf(types: InputType[]): MailLinkClassification['subject'] {
  const mail = types.includes('headers') || types.includes('message');
  const link = types.includes('url');
  if (mail && link) return 'mail and links';
  if (mail) return 'mail';
  if (link) return 'link';
  if (types.includes('domain')) return 'domain';
  return 'email address';
}

/**
 * Classifies the investigated mail or link as legitimate, spam, phishing,
 * suspicious or unclear. It never contradicts the verdict: a high-risk verdict
 * is never "legitimate" and a benign one is never "phishing".
 */
export function classify(args: { indicators: Indicator[]; assessment: RiskAssessment | null; inputTypes: InputType[]; artifacts?: InvestigationArtifacts | null }): MailLinkClassification | null {
  const { indicators, assessment: a } = args;
  if (!a) return null;
  const subject = subjectOf(args.inputTypes);
  const sorted = [...indicators].sort((x, y) => SEVERITY_ORDER[y.severity] - SEVERITY_ORDER[x.severity] || y.confidence - x.confidence);
  const phishing = sorted.filter(isPhishing);
  const strongPhish = phishing.filter((i) => atLeast(i, 'medium'));
  const spam = sorted.filter((i) => SPAM_CODES.has(i.code));
  const hardSpam = spam.filter((i) => HARD_SPAM.has(i.code));
  const benign = sorted.filter((i) => i.polarity === 'benign');
  const authFail = sorted.filter((i) => AUTH_FAIL.includes(i.code));
  const freemailInds = sorted.filter((i) => FREEMAIL.includes(i.code));
  const freemail = freemailInds.length > 0;
  const reasons: MailLinkClassification['reasons'] = [];
  const cite = (text: string, xs: Indicator[]) => reasons.push({ text, indicatorIds: xs.slice(0, 5).map((i) => i.id) });
  const signals = { phishing: [...new Set(phishing.map((i) => i.code))], spam: [...new Set(spam.map((i) => i.code))], legitimate: [...new Set(benign.map((i) => i.code))] };
  const out = (label: MailLinkClassification['label'], confidence: MailLinkClassification['confidence'], summary: string): MailLinkClassification => ({ label, subject, confidence, summary, reasons, signals });

  // 1. Phishing: the verdict is high risk, or a suspicious verdict is driven by phishing-specific evidence.
  const critical = phishing.filter((i) => atLeast(i, 'high'));
  if (a.verdict === 'high_risk' || (a.verdict === 'suspicious' && critical.length > 0)) {
    cite(`Phishing evidence: ${titles(critical.length ? critical : strongPhish.length ? strongPhish : phishing)}`, critical.length ? critical : strongPhish.length ? strongPhish : phishing);
    if (spam.length) cite(`Also contains spam-style content: ${titles(spam, 2)}`, spam);
    return out('phishing', a.verdict === 'high_risk' && critical.length > 0 ? 'high' : 'medium', `This ${subject} shows the hallmarks of phishing: it tries to obtain credentials, money or data, or impersonates someone. Do not click, reply or enter anything.`);
  }

  // 2. Suspicious with phishing-type evidence but nothing decisive.
  if (a.verdict === 'suspicious' && strongPhish.length > 0) {
    cite(`Phishing-type evidence: ${titles(strongPhish)}`, strongPhish);
    return out('suspicious', 'medium', `This ${subject} has phishing-type warning signs but nothing decisive. Treat it as untrusted and verify it through a channel you already know.`);
  }

  // 3. Spam: bulk or scam content without phishing-type evidence of medium severity or above.
  if (spam.length && strongPhish.length === 0) {
    const authenticated = benign.some((i) => i.code === 'EMAIL_DMARC_PASS' || i.code === 'CORR_CONSISTENT_SENDER');
    const bulkOnly = hardSpam.length === 0 && spam.every((i) => i.code === 'MESSAGE_SPAM_BULK_FOOTER' || i.code === 'MESSAGE_SPAM_PROMOTIONAL' || i.code === 'MESSAGE_GENERIC_GREETING');
    if (bulkOnly && authenticated && authFail.length === 0 && a.verdict !== 'suspicious') {
      cite(`Bulk/marketing content: ${titles(spam, 2)}`, spam);
      cite(`Sender is authenticated: ${titles(benign, 2)}`, benign);
      return out('legitimate', 'medium', `This looks like legitimate bulk or marketing mail from an authenticated sender. Unwanted, perhaps, but not phishing; unsubscribing via the sender’s own footer is reasonable.`);
    }
    cite(`Spam content: ${titles(spam)}`, spam);
    if (authFail.length) cite(`Sender authentication failed: ${titles(authFail, 2)}`, authFail);
    if (freemail) cite('Sent from a free consumer mailbox', freemailInds);
    return out('spam', hardSpam.length || authFail.length || freemail ? 'high' : 'medium', `This ${subject} is spam: unsolicited bulk, promotional or scam-offer content. No credential theft was detected, but scam offers can still cost money; do not respond.`);
  }

  // 4. Legitimate: the verdict is benign (which already requires independent positive evidence).
  if (a.verdict === 'benign') {
    cite(`Positive evidence: ${titles(benign)}`, benign);
    const weak = phishing.filter((i) => i.severity === 'low');
    if (weak.length) cite(`Minor observations that did not change this: ${titles(weak, 2)}`, weak);
    return out('legitimate', benign.length >= 3 && weak.length === 0 ? 'high' : 'medium', `This ${subject} is consistent with a legitimate sender or site. That is not a guarantee: legitimate accounts and sites get compromised.`);
  }

  if (a.verdict === 'suspicious') {
    const risk = sorted.filter((i) => i.polarity === 'risk');
    cite(`Risk findings: ${titles(risk)}`, risk);
    return out('suspicious', 'low', `This ${subject} has risk findings that are not specific to phishing or spam. Verify before trusting it.`);
  }

  // Inconclusive: say what is missing.
  const gaps = [...a.coverage.unavailable, ...a.coverage.failed].filter((g) => ['dns', 'tls', 'redirects', 'rdap', 'sitecrawl'].includes(g.analyzer));
  if (phishing.length) cite(`Weak phishing-type observations: ${titles(phishing, 2)}`, phishing);
  if (gaps.length) reasons.push({ text: `Evidence could not be collected: ${gaps.map((g) => g.analyzer).join(', ')}`, indicatorIds: [] });
  if (!reasons.length) reasons.push({ text: 'Not enough independent evidence either way.', indicatorIds: [] });
  return out('unclear', 'low', `There is not enough evidence to call this ${subject} legitimate, spam or phishing. Treat it with caution and verify the sender or site independently.`);
}
