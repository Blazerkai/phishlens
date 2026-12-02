import { parse } from 'tldts';
import type { Brand, CrawledPage, SiteCrawl } from '@phishlens/shared';
import type { IndicatorDraft } from '../../engine/indicators/index.js';
import { subject } from '../../engine/subjects.js';
import { isIpLiteral } from '../../security/ip.js';

const registrable = (host: string): string => (isIpLiteral(host) ? host : parse(host, { allowPrivateDomains: true }).domain ?? host);
const path = (url: string) => {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return url;
  }
};
const list = (xs: string[], n = 3) => xs.slice(0, n).join(', ') + (xs.length > n ? ` (+${xs.length - n} more)` : '');

const SCRIPT_RULES: Record<string, { code: string; title: string; description: string; severity: 'low' | 'medium' | 'high' | 'critical'; confidence: number }> = {
  'obfuscated-script': {
    code: 'SITE_OBFUSCATED_SCRIPT',
    title: 'Page runs obfuscated inline script',
    description: 'Inline script is hidden behind eval/atob/unescape decoding or machine-obfuscated identifiers. Legitimate sites ship minified code, rarely code that decodes itself at run time; phishing kits use this to hide redirects, cloaking and data collection from scanners.',
    severity: 'medium',
    confidence: 0.45,
  },
  'key-capture': {
    code: 'SITE_KEYSTROKE_CAPTURE',
    title: 'Page captures keystrokes and sends data over the network',
    description: 'Inline script listens to key events and makes network calls. Credential harvesters capture what is typed before the form is even submitted.',
    severity: 'medium',
    confidence: 0.4,
  },
  'anti-analysis': {
    code: 'SITE_ANTI_ANALYSIS',
    title: 'Page blocks inspection (right-click / F12 / view-source / devtools trap)',
    description: 'The page disables the context menu, developer-tools shortcuts or traps the debugger. Genuine sites rarely care whether visitors read their source; phishing kits do.',
    severity: 'medium',
    confidence: 0.45,
  },
  'bot-detection': {
    code: 'SITE_BOT_DETECTION',
    title: 'Page checks whether the visitor is a bot or scanner',
    description: 'Script inspects navigator.webdriver or the user agent for crawler keywords. Cloaking kits show scanners a harmless page and victims the real one, so a clean-looking result here may not be what a victim sees.',
    severity: 'low',
    confidence: 0.3,
  },
  'victim-ip-lookup': {
    code: 'SITE_VICTIM_IP_LOOKUP',
    title: 'Page looks up the visitor’s IP address / location',
    description: 'Script calls an IP-geolocation service. Kits log victim location and filter visitors by country; ordinary sites rarely do it client-side.',
    severity: 'low',
    confidence: 0.25,
  },
  'script-exfil-channel': {
    code: 'SITE_SCRIPT_EXFIL_CHANNEL',
    title: 'Script references a chat/webhook collection channel',
    description: 'Inline script contains a Telegram bot, Discord or Slack webhook URL — the usual way kits deliver stolen data to the operator.',
    severity: 'high',
    confidence: 0.8,
  },
  clickfix: {
    code: 'SITE_CLICKFIX',
    title: 'Page tricks the visitor into running a command (ClickFix)',
    description: 'The page copies a shell command to the clipboard and/or tells the visitor to press Win+R and paste. This is a malware delivery technique disguised as a CAPTCHA or "fix"; the visitor runs the attacker’s command themselves.',
    severity: 'critical',
    confidence: 0.85,
  },
};

/**
 * Indicators from a completed crawl. Rules fire on observable page behaviour and
 * the *combination* with who operates the host (brand claims on a non-official
 * domain, credential forms with no real site around them). Words such as "login"
 * are never flagged on their own.
 */
export function siteHeuristics(crawl: SiteCrawl, brands: Brand[]): IndicatorDraft[] {
  if (crawl.status !== 'completed') return [];
  const out: IndicatorDraft[] = [];
  const host = crawl.hostname;
  const site = registrable(host);
  const subj = subject.host(host);
  const src = `Site crawl of ${host} (${crawl.pages.filter((p) => p.status !== null).length} pages)`;
  const base = { subject: subj, source: src, provenance: 'network' as const, category: 'SITE_CONTENT' as const };
  const pages = crawl.pages.filter((p) => p.status !== null && p.status < 400);

  const pagesWith = (pred: (p: CrawledPage) => boolean) => pages.filter(pred);
  const where = (ps: CrawledPage[]) => `${list(ps.map((p) => path(p.url)))}`;

  // --- Credential and payment collection --------------------------------------
  const pwPages = pagesWith((p) => p.hasPasswordField);
  if (pwPages.length) {
    out.push({
      ...base,
      code: 'SITE_PASSWORD_FIELD',
      title: `Site collects passwords (${pwPages.length} page${pwPages.length === 1 ? '' : 's'})`,
      description: 'The crawl found at least one password field. Normal for genuine sign-in pages; it matters together with who operates the domain (lookalike, registration age, brand claims — see correlation findings).',
      severity: 'info',
      confidence: 1,
      polarity: 'neutral',
      evidence: `${host}: ${where(pwPages)}`,
    });
  }
  const insecure = pwPages.filter((p) => p.url.startsWith('http:'));
  if (insecure.length) {
    out.push({
      ...base,
      code: 'SITE_PASSWORD_OVER_HTTP',
      title: 'Password form served over plain HTTP',
      description: 'A page asking for a password is delivered without encryption. Genuine sign-in pages are HTTPS; throwaway phishing pages often are not.',
      severity: 'medium',
      confidence: 0.6,
      evidence: `${host}: ${where(insecure)}`,
    });
  }

  const exfilForms = pages.flatMap((p) => p.forms.filter((f) => f.exfilChannel).map((f) => ({ p, f })));
  if (exfilForms.length) {
    const { p, f } = exfilForms[0]!;
    const sensitive = exfilForms.some((x) => x.f.hasPassword || x.f.sensitiveFields.length);
    const hardChannel = /Telegram|Discord|Slack|tunnel|request-capture/.test(f.exfilChannel!);
    out.push({
      ...base,
      code: 'SITE_FORM_EXFIL_CHANNEL',
      title: `Form posts to ${f.exfilChannel}`,
      description: hardChannel
        ? 'The form delivers submissions to a chat webhook, bot or throwaway capture endpoint. Legitimate sites post to their own backend; credential-harvesting kits use these channels to receive stolen data instantly.'
        : 'The form posts to a third-party relay or collector instead of the site’s own backend. Plausible for small sites; the same mechanism is commonly used by phishing pages to collect submissions.',
      severity: hardChannel ? 'high' : sensitive ? 'medium' : 'low',
      confidence: hardChannel ? 0.85 : sensitive ? 0.5 : 0.3,
      evidence: `${path(p.url)} → ${f.action?.slice(0, 160)}${sensitive ? ' (form collects credentials or sensitive data)' : ''}`,
    });
  }

  const offsite = pages.flatMap((p) => p.forms.filter((f) => f.offsite && !f.exfilChannel && (f.hasPassword || f.sensitiveFields.length)).map((f) => ({ p, f })));
  if (offsite.length) {
    const { p, f } = offsite[0]!;
    out.push({
      ...base,
      code: 'SITE_SENSITIVE_FORM_OFFSITE',
      title: 'Form collecting credentials or payment data submits to another domain',
      description: 'A form with a password or sensitive field sends its data to a different registrable domain than the site you are on. Single sign-on and payment providers do this legitimately; credential-harvesting kits post to a separate collection server.',
      severity: 'medium',
      confidence: 0.55,
      evidence: `${path(p.url)} → ${f.action?.slice(0, 160)}`,
    });
  }

  const phrase = pages.flatMap((p) => p.forms.filter((f) => f.sensitiveFields.includes('recovery phrase')).map((f) => ({ p, f })));
  if (phrase.length) {
    out.push({
      ...base,
      code: 'SITE_SEED_PHRASE_REQUEST',
      title: 'Page asks for a wallet recovery phrase or private key',
      description: 'No legitimate service ever asks you to type a recovery phrase or private key into a web form. Wallet-drainer phishing pages exist solely to collect them.',
      severity: 'critical',
      confidence: 0.85,
      evidence: `${path(phrase[0]!.p.url)}: form field for recovery phrase / private key`,
    });
  }

  const payment = pages.filter((p) => p.forms.some((f) => f.sensitiveFields.includes('card number') && f.sensitiveFields.includes('cvv')));
  if (payment.length) {
    out.push({
      ...base,
      code: 'SITE_PAYMENT_CARD_FORM',
      title: 'Page collects card number and security code directly',
      description: 'The site handles raw card data in its own form rather than a hosted payment field. Normal for some shops; phishing pages that imitate payment or delivery fees do exactly this. Weigh against domain age and brand claims.',
      severity: 'low',
      confidence: 0.35,
      evidence: `${host}: ${where(payment)}`,
    });
  }

  const otpWithPw = pages.filter((p) => p.forms.some((f) => f.hasPassword && f.sensitiveFields.some((s) => s === 'one-time code' || s === 'pin' || s === 'ssn' || s === 'bank account')));
  if (otpWithPw.length) {
    out.push({
      ...base,
      code: 'SITE_MULTI_CREDENTIAL_FORM',
      title: 'Single form asks for a password plus one-time code, PIN, SSN or bank number',
      description: 'Real sites collect these separately, in sequence. A single form harvesting several secrets at once is typical of phishing kits (and of real-time MFA relay pages).',
      severity: 'medium',
      confidence: 0.5,
      evidence: `${host}: ${where(otpWithPw)}`,
    });
  }

  // --- Brand impersonation on the page ------------------------------------------------
  const claimers = pagesWith((p) => p.brandClaims.length > 0);
  if (claimers.length) {
    const names = [...new Set(claimers.flatMap((p) => p.brandClaims))];
    const collects = claimers.some((p) => p.hasPasswordField || p.forms.some((f) => f.sensitiveFields.length));
    out.push({
      ...base,
      code: 'SITE_BRAND_CLAIM_ON_UNOFFICIAL_DOMAIN',
      title: `Page presents itself as ${list(names, 2)} but ${site} is not an official domain`,
      description: collects
        ? 'The page names a watchlist brand in its title, headings, logo or footer while collecting credentials or sensitive data, and the domain is not one of the brand’s official domains. This is the defining pattern of brand-impersonation phishing.'
        : 'The page names a watchlist brand in its title, headings, logo or footer but the domain is not one of the brand’s official domains. Fan sites, resellers, reviews and documentation do this legitimately; it only matters when the page also collects credentials or the domain imitates the brand.',
      severity: collects ? 'high' : 'low',
      confidence: collects ? 0.75 : 0.2,
      evidence: `${host} claims ${names.join(', ')} on ${where(claimers)}${collects ? ' and collects credentials or sensitive data' : ''}`,
    });
  }

  const hotlink = pagesWith((p) => p.brandAssetHosts.length > 0);
  if (hotlink.length) {
    const hosts = [...new Set(hotlink.flatMap((p) => p.brandAssetHosts))];
    out.push({
      ...base,
      code: 'SITE_BRAND_ASSET_HOTLINK',
      title: 'Page loads images/scripts directly from an official brand domain',
      description: 'Copied pages often keep loading the real brand’s logo or stylesheet from the original server, so they look right with no effort. A genuine site on another domain has no reason to hotlink the brand’s assets.',
      severity: 'medium',
      confidence: 0.5,
      evidence: `${host} loads assets from ${list(hosts)} (${where(hotlink)})`,
    });
  }

  // --- Pressure language on the page ------------------------------------------------------
  const lang = pagesWith((p) => p.languageSignals.includes('credential_request') && p.languageSignals.some((s) => s !== 'credential_request'));
  if (lang.length) {
    const p = lang[0]!;
    out.push({
      ...base,
      code: 'SITE_PRESSURE_LANGUAGE',
      title: 'Page text combines a credential request with urgency, threat or reward language',
      description: 'The visible text asks the visitor to provide or verify credentials and adds pressure (deadline, account suspension, prize). Pressure plus a credential request is the social-engineering core of phishing.',
      severity: 'medium',
      confidence: p.hasPasswordField ? 0.5 : 0.35,
      evidence: `${path(p.url)}: ${p.languageSignals.join(' + ')}${p.languageExcerpt ? ` — “${p.languageExcerpt}”` : ''}`,
    });
  }

  // --- Script behaviour and hidden content ----------------------------------------------------
  const seenRules = new Set<string>();
  for (const p of pages) {
    for (const f of p.scriptFindings) {
      const rule = SCRIPT_RULES[f];
      if (!rule || seenRules.has(f)) continue;
      seenRules.add(f);
      const on = pagesWith((x) => x.scriptFindings.includes(f));
      out.push({ ...base, code: rule.code, title: rule.title, description: rule.description, severity: rule.severity, confidence: rule.confidence, evidence: `${host}: ${where(on)}` });
    }
  }

  const hiddenFrames = pages.flatMap((p) => p.iframes.filter((f) => f.hidden && f.src).map((f) => ({ p, f }))).filter(({ f }) => {
    try {
      return registrable(new URL(f.src!).hostname) !== site;
    } catch {
      return false;
    }
  });
  if (hiddenFrames.length) {
    out.push({
      ...base,
      code: 'SITE_HIDDEN_IFRAME',
      title: 'Hidden iframe loads content from another domain',
      description: 'An invisible frame pulls in a third-party page. It can load tracking, a second-stage page or an exploit kit without the visitor seeing it.',
      severity: 'medium',
      confidence: 0.4,
      evidence: `${path(hiddenFrames[0]!.p.url)} → ${hiddenFrames[0]!.f.src!.slice(0, 160)}`,
    });
  }

  const downloads = pagesWith((p) => p.downloadLinks.length > 0);
  if (downloads.length) {
    const files = [...new Set(downloads.flatMap((p) => p.downloadLinks))];
    const executable = files.some((f) => /\.(?:exe|msi|scr|bat|cmd|com|pif|vbs|vbe|jse?|wsf|hta|lnk|iso|img|apk|jar|ps1|docm|xlsm|pptm)(?:[?#]|$)/i.test(f));
    out.push({
      ...base,
      code: 'SITE_RISKY_DOWNLOAD_LINK',
      title: executable ? 'Page links to an executable or macro-enabled file' : 'Page links to an archive download',
      description: 'The site offers a file that can run code on the visitor’s computer. Software vendors do this routinely, so alone it is weak; it matters together with a brand claim, a lookalike or new domain, or a credential prompt. Check who operates the domain before opening anything.',
      severity: executable ? 'low' : 'info',
      confidence: executable ? 0.25 : 1,
      ...(executable ? {} : { polarity: 'neutral' as const }),
      evidence: `${host} links to ${list(files.map((f) => f.slice(0, 100)), 2)}`,
    });
  }

  // --- Site shape -----------------------------------------------------------------------------------
  const fetched = crawl.pages.filter((p) => p.status !== null && p.status < 400 && p.contentType && /html/i.test(p.contentType));
  const pw = fetched.find((p) => p.hasPasswordField);
  if (pw && fetched.length <= 2 && !crawl.truncated && pw.textLength < 1500 && crawl.sitemap.urlCount === 0) {
    out.push({
      ...base,
      code: 'SITE_THIN_CREDENTIAL_PAGE',
      title: 'Credential page with almost no site around it',
      description: 'The crawl found a password form and little else: no further pages, no sitemap, very little text. Real services have navigation, help and legal pages; throwaway phishing pages are a single form.',
      severity: 'low',
      confidence: 0.35,
      evidence: `${host}: ${fetched.length} HTML page${fetched.length === 1 ? '' : 's'}, ${pw.textLength} characters of text, password form at ${path(pw.url)}`,
    });
  }

  const hiddenFromSearch = pw && /\bnoindex\b/i.test(pw.robotsMeta ?? '');
  if (hiddenFromSearch) {
    out.push({
      ...base,
      code: 'SITE_NOINDEX_CREDENTIAL_PAGE',
      title: 'Credential page asks search engines not to index it',
      description: 'Phishing pages often set noindex so they stay out of search results (and out of takedown crawlers). Some genuine account pages do this too, which is why the weight is low.',
      severity: 'low',
      confidence: 0.25,
      evidence: `${path(pw!.url)} — robots meta "${pw!.robotsMeta}"`,
    });
  }

  // --- Neutral observations: SEO profile and site structure ---------------------------------------------
  if (crawl.seo) {
    const s = crawl.seo;
    out.push({
      ...base,
      code: 'SITE_SEO_PROFILE',
      title: s.issues.length === 0 ? 'Search-engine metadata complete' : `Search-engine metadata: ${s.issues.length} gap${s.issues.length === 1 ? '' : 's'}`,
      description: 'On-page SEO signals of the landing page (title, description, canonical, headings, robots, sitemap). Context only: legitimate small sites skip them and phishing pages sometimes copy them from the real site, so this never changes the verdict.',
      severity: 'info',
      confidence: 1,
      polarity: 'neutral',
      evidence: s.issues.length ? s.issues.slice(0, 6).join('; ') : `Title, description, canonical, headings, robots.txt and sitemap present${s.hasStructuredData ? ', structured data' : ''}`,
    });
  }
  return out;
}
