import { parse } from 'tldts';
import type { Brand, CrawledForm, CrawledPage } from '@phishlens/shared';
import { findPatterns, htmlToText } from '../message/index.js';
import { PRESSURE_CATEGORIES } from '../message/patterns.js';
import { isIpLiteral } from '../../security/ip.js';

/**
 * Static extraction from one HTML document. Nothing is executed, rendered or
 * fetched: this reads exactly what the server sent. All matching is bounded
 * (inputs are size-capped upstream) and uses linear-time patterns.
 */

export type ExtractedPage = Omit<CrawledPage, 'url' | 'depth' | 'status' | 'error' | 'contentType' | 'bytes'>;

export interface Extraction {
  page: ExtractedPage;
  /** Same-host links to consider crawling (absolute, fragment-less). */
  links: string[];
  /** Visible text (not persisted). */
  text: string;
}

const registrable = (host: string): string => (isIpLiteral(host) ? host : parse(host, { allowPrivateDomains: true }).domain ?? host);
const bare = (host: string) => host.toLowerCase().replace(/^www\./, '');

export function parseAttrs(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw))) out[m[1]!.toLowerCase()] = decode(m[2] ?? m[3] ?? m[4] ?? '');
  return out;
}

const NAMED_ENTITIES: Record<string, string> = { nbsp: ' ', trade: '™', copy: '©', reg: '®', mdash: '—', ndash: '–', hellip: '…', rsquo: '’', lsquo: '‘', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', middot: '·', bull: '•' };

function decode(s: string): string {
  return s
    .replace(/&([a-z]{2,8});/gi, (m, n: string) => NAMED_ENTITIES[n.toLowerCase()] ?? m)
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&#x([0-9a-f]+);/gi, (_, h: string) => safeCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d: string) => safeCodePoint(Number(d)));
}

function safeCodePoint(n: number): string {
  return Number.isInteger(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : '';
}

function tags(html: string, name: string, limit = 400): Record<string, string>[] {
  const out: Record<string, string>[] = [];
  const re = new RegExp(`<${name}\\b([^>]*)>`, 'gi');
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) && out.length < limit) out.push(parseAttrs(m[1]!));
  return out;
}

function resolve(href: string | undefined, base: string): URL | null {
  if (!href) return null;
  const h = href.trim();
  if (!h || /^(?:javascript|mailto|tel|sms|data|blob|about):/i.test(h)) return null;
  try {
    const u = new URL(h, base);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Collection channels used by credential-harvesting kits
// ---------------------------------------------------------------------------

const EXFIL_CHANNELS: [RegExp, string][] = [
  [/api\.telegram\.org\/bot/i, 'Telegram bot API'],
  [/(?:discord|discordapp)\.com\/api\/webhooks\//i, 'Discord webhook'],
  [/hooks\.slack\.com\/services\//i, 'Slack webhook'],
  [/(?:^|\/\/)(?:www\.)?formspree\.io/i, 'Formspree form relay'],
  [/formsubmit\.co/i, 'FormSubmit form relay'],
  [/web3forms\.com/i, 'Web3Forms form relay'],
  [/getform\.io/i, 'Getform form relay'],
  [/formspark\.io/i, 'Formspark form relay'],
  [/script\.google\.com\/macros\//i, 'Google Apps Script collector'],
  [/docs\.google\.com\/forms\//i, 'Google Forms'],
  [/api\.emailjs\.com/i, 'EmailJS relay'],
  [/webhook\.site|requestbin|pipedream\.net/i, 'request-capture service'],
  [/\.(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net)\b/i, 'tunnel endpoint'],
];

export function exfilChannel(url: string): string | null {
  for (const [re, name] of EXFIL_CHANNELS) if (re.test(url)) return name;
  return null;
}

// ---------------------------------------------------------------------------
// Forms
// ---------------------------------------------------------------------------

// Lookarounds instead of \b: field names like "otp_code" or "card_cvv" treat "_" as a word character.
const SENSITIVE_FIELDS: [string, RegExp][] = [
  ['card number', /card.?(?:num|number|no)(?![a-z])|(?<![a-z])cc.?num|cardnumber|ccnumber|cc-number/i],
  ['cvv', /(?<![a-z])cv[vc]2?(?![a-z])|security.?code|cc-csc/i],
  ['ssn', /(?<![a-z])ssn(?![a-z])|social.?security/i],
  ['one-time code', /(?<![a-z])otp(?![a-z])|one.?time.?(?:code|pass)|verification.?code|(?<![a-z0-9])[23]fa(?![a-z])|(?<![a-z])mfa(?![a-z])|sms.?code|auth(?:enticator)?.?code/i],
  ['pin', /(?<![a-z])pin(?:.?code)?(?![a-z])/i],
  ['recovery phrase', /seed.?phrase|recovery.?phrase|mnemonic|secret.?(?:recovery.?)?phrase|private.?key|wallet.?phrase/i],
  ['bank account', /(?<![a-z])iban(?![a-z])|routing.?(?:num|number)|account.?(?:num|number)|sort.?code/i],
];

function parseForms(html: string, pageUrl: string): CrawledForm[] {
  const forms: CrawledForm[] = [];
  const re = /<form\b([^>]*)>([\s\S]*?)(?:<\/form>|$)/gi;
  const pageHost = new URL(pageUrl).hostname;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) && forms.length < 20) {
    const attrs = parseAttrs(m[1]!);
    const body = m[2]!.slice(0, 60_000);
    const inputs: Record<string, string>[] = [...tags(body, 'input', 80), ...tags(body, 'textarea', 20).map((a) => ({ ...a, type: 'textarea' })), ...tags(body, 'select', 20).map((a) => ({ ...a, type: 'select' }))];
    const fieldTypes = [...new Set(inputs.map((i) => (i.type ?? 'text').toLowerCase()))];
    const sensitive = new Set<string>();
    for (const i of inputs) {
      const hay = `${i.name ?? ''} ${i.id ?? ''} ${i.placeholder ?? ''} ${i.autocomplete ?? ''} ${i['aria-label'] ?? ''}`;
      for (const [label, rx] of SENSITIVE_FIELDS) if (rx.test(hay)) sensitive.add(label);
    }
    const target = resolve(attrs.action, pageUrl);
    const actionUrl = target?.href ?? null;
    forms.push({
      action: actionUrl ?? (attrs.action ? attrs.action.slice(0, 200) : null),
      method: (attrs.method ?? 'get').toLowerCase(),
      hasPassword: fieldTypes.includes('password'),
      fieldTypes,
      sensitiveFields: [...sensitive],
      offsite: !!target && registrable(target.hostname) !== registrable(pageHost),
      exfilChannel: actionUrl ? exfilChannel(actionUrl) : null,
    });
  }
  return forms;
}

// ---------------------------------------------------------------------------
// Inline script behaviour
// ---------------------------------------------------------------------------

const SHELL_PAYLOAD = /powershell|mshta|cmd(?:\.exe)?\s*\/c|wscript|cscript|rundll32|certutil|bitsadmin|curl\s[^\n"']{0,160}\|\s*(?:sh|bash)|iex\s*\(|invoke-expression/i;
const CLIPBOARD_WRITE = /navigator\.clipboard\.writeText|execCommand\(\s*["']copy["']|clipboardData\.setData/i;

/** Behaviour codes found in inline script text. */
export function scriptBehaviours(scripts: string, visibleText: string): string[] {
  const found = new Set<string>();
  const s = scripts.slice(0, 400_000);
  if (
    /eval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\b/.test(s) ||
    /document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(/.test(s) ||
    /atob\(\s*["'][A-Za-z0-9+/=]{240,}/.test(s) ||
    /(?:\\x[0-9a-f]{2}){16,}/i.test(s) ||
    (s.match(/\b_0x[0-9a-f]{4,6}\b/g)?.length ?? 0) >= 12
  ) {
    found.add('obfuscated-script');
  }
  if (/addEventListener\(\s*["']key(?:down|up|press)["']|\bonkey(?:down|up|press)\s*=/.test(s) && /fetch\s*\(|XMLHttpRequest|sendBeacon|\.send\s*\(/.test(s)) found.add('key-capture');
  if (
    /contextmenu[\s\S]{0,160}preventDefault|oncontextmenu\s*=\s*["']?\s*return\s+false|keyCode\s*={1,3}\s*123\b|key\s*={1,3}\s*["']F12["']|ctrlKey[\s\S]{0,100}(?:keyCode|which)\s*={1,3}\s*85\b|setInterval\s*\(\s*(?:function\s*\(\s*\)\s*)?\{?\s*debugger/i.test(s)
  ) {
    found.add('anti-analysis');
  }
  if (/navigator\.webdriver|(?:userAgent|navigator\.appVersion)[\s\S]{0,80}(?:bot\b|crawl|spider|headless|curl|python|scanner)/i.test(s)) found.add('bot-detection');
  if (/api\.ipify\.org|ipinfo\.io|ip-api\.com|ipapi\.co|geolocation-db\.com|ifconfig\.me/i.test(s)) found.add('victim-ip-lookup');
  for (const [re] of EXFIL_CHANNELS.slice(0, 5)) if (re.test(s)) found.add('script-exfil-channel');
  if ((CLIPBOARD_WRITE.test(s) && SHELL_PAYLOAD.test(s)) || (/\bwin(?:dows)?\s*(?:key)?\s*\+\s*r\b/i.test(visibleText) && /\bctrl\s*\+\s*v\b/i.test(visibleText))) found.add('clickfix');
  return [...found];
}

// ---------------------------------------------------------------------------
// Files and assets
// ---------------------------------------------------------------------------

const DOWNLOAD_EXT = /\.(?:exe|msi|scr|bat|cmd|com|pif|vbs|vbe|js|jse|wsf|hta|lnk|iso|img|dmg|apk|jar|ps1|docm|xlsm|pptm|zip|rar|7z)(?:[?#]|$)/i;
export const STATIC_EXT = /\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|css|js|mjs|json|xml|txt|woff2?|ttf|eot|otf|map|mp4|webm|mp3|wav|ogg|pdf|docx?|xlsx?|pptx?|zip|rar|7z|gz|tar|exe|msi|dmg|iso|apk)(?:[?#]|$)/i;

function isHidden(a: Record<string, string>): boolean {
  const style = (a.style ?? '').replace(/\s+/g, '').toLowerCase();
  return (
    'hidden' in a ||
    /display:none|visibility:hidden|opacity:0(?:[;"]|$)|width:0|height:0|left:-\d{3,}|top:-\d{3,}/.test(style) ||
    /^0+(?:px)?$/.test(a.width ?? 'x') ||
    /^0+(?:px)?$/.test(a.height ?? 'x')
  );
}

// ---------------------------------------------------------------------------
// Main extraction
// ---------------------------------------------------------------------------

export function extractPage(html: string, pageUrl: string, brands: Brand[]): Extraction {
  const baseTag = tags(html, 'base', 1)[0]?.href;
  const base = resolve(baseTag, pageUrl)?.href ?? pageUrl;
  const page = new URL(pageUrl);
  const pageSite = registrable(page.hostname);
  const text = htmlToText(html).slice(0, 200_000);

  const title = decode(html.match(/<title[^>]*>([\s\S]{0,400}?)<\/title>/i)?.[1] ?? '').replace(/\s+/g, ' ').trim() || null;
  const metas = tags(html, 'meta', 120);
  const metaByName = (n: string) => metas.find((m) => (m.name ?? m.property ?? '').toLowerCase() === n)?.content?.trim() || null;
  const canonical = tags(html, 'link', 120).find((l) => (l.rel ?? '').toLowerCase().split(/\s+/).includes('canonical'))?.href ?? null;
  const lang = html.match(/<html\b[^>]*\blang\s*=\s*["']?([A-Za-z-]{2,10})/i)?.[1] ?? null;
  const h1 = [...html.matchAll(/<h1\b[^>]*>([\s\S]*?)<\/h1>/gi)].slice(0, 5).map((m) => decode(m[1]!.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim()).filter(Boolean);

  const internal = new Set<string>();
  const externalHosts = new Set<string>();
  for (const a of tags(html, 'a', 600)) {
    const u = resolve(a.href, base);
    if (!u) continue;
    if (bare(u.hostname) === bare(page.hostname)) {
      u.hash = '';
      internal.add(u.href);
    } else externalHosts.add(u.hostname.toLowerCase());
  }

  const downloads = new Set<string>();
  for (const a of tags(html, 'a', 600)) {
    const u = resolve(a.href, base);
    if (u && DOWNLOAD_EXT.test(u.pathname + u.search)) downloads.add(u.href.slice(0, 200));
  }

  const iframes = tags(html, 'iframe', 30).map((f) => {
    const u = resolve(f.src, base);
    return { src: u ? u.href.slice(0, 200) : (f.src ?? null), hidden: isHidden(f) };
  });

  const scriptHosts = new Set<string>();
  for (const s of tags(html, 'script', 200)) {
    const u = resolve(s.src, base);
    if (u && registrable(u.hostname) !== pageSite) scriptHosts.add(u.hostname.toLowerCase());
  }

  // Brand assets hotlinked from an official brand domain while this site is not that brand.
  const brandAssets = new Set<string>();
  const assetUrls = [...tags(html, 'img', 200).map((i) => i.src), ...tags(html, 'link', 120).map((l) => l.href), ...tags(html, 'script', 200).map((s) => s.src)];
  for (const raw of assetUrls) {
    const u = resolve(raw, base);
    if (!u) continue;
    const reg = registrable(u.hostname);
    if (reg === pageSite) continue;
    if (brands.some((b) => b.officialDomains.includes(reg) && !b.officialDomains.includes(pageSite))) brandAssets.add(u.hostname.toLowerCase());
  }

  const inlineScripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter((m) => !/\bsrc\s*=/i.test(m[1]!) && !/type\s*=\s*["']?(?:application\/(?:ld\+)?json|text\/template)/i.test(m[1]!))
    .map((m) => m[2]!)
    .join('\n');

  // Brand claims: title, headings, logo alt text and "© Brand" / "Brand Security Team" in the text.
  const claimed = new Set<string>();
  const headline = `${title ?? ''} ${h1.join(' ')} ${tags(html, 'img', 200).map((i) => `${i.alt ?? ''} ${i.title ?? ''}`).join(' ')} ${metaByName('og:site_name') ?? ''} ${metaByName('application-name') ?? ''}`.toLowerCase();
  for (const b of brands) {
    if (b.officialDomains.includes(pageSite)) continue;
    if (b.keywords.some((kw) => new RegExp(`(?:^|[^a-z0-9])${kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^a-z0-9]|$)`, 'i').test(headline))) claimed.add(b.name);
  }
  // A "© Brand" footer says the site belongs to the brand. Looser phrases ("Brand support", "the Brand team") are not used:
  // on a web page they overwhelmingly appear in third-party content such as quotes, job listings and how-to guides.
  for (const b of brands) {
    if (b.officialDomains.includes(pageSite) || claimed.has(b.name)) continue;
    if (b.keywords.some((kw) => new RegExp(`(?:©|&copy;|copyright)\\s*(?:\\d{4}\\s*[-–]?\\s*)?(?:\\d{4}\\s*)?${kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9])`, 'i').test(text.slice(-4000) + ' ' + text.slice(0, 2000)))) claimed.add(b.name);
  }

  const hits = findPatterns(text.slice(0, 20_000)).filter((h) => (PRESSURE_CATEGORIES as string[]).includes(h.category));
  const forms = parseForms(html, base);
  const jsonLd = /<script\b[^>]*type\s*=\s*["']?application\/ld\+json/i.test(html);

  return {
    page: {
      title,
      metaDescription: metaByName('description'),
      canonical,
      robotsMeta: metaByName('robots'),
      lang,
      h1,
      hasOpenGraph: metas.some((m) => /^og:/i.test(m.property ?? '')),
      hasStructuredData: jsonLd,
      forms,
      hasPasswordField: forms.some((f) => f.hasPassword) || /<input\b[^>]*\btype\s*=\s*["']?password\b/i.test(html),
      internalLinkCount: internal.size,
      externalHosts: [...externalHosts].slice(0, 50),
      iframes,
      scriptHosts: [...scriptHosts].slice(0, 30),
      scriptFindings: scriptBehaviours(inlineScripts, text),
      downloadLinks: [...downloads].slice(0, 10),
      brandAssetHosts: [...brandAssets].slice(0, 10),
      textLength: text.length,
      brandClaims: [...claimed],
      languageSignals: [...new Set(hits.map((h) => h.category))],
      languageExcerpt: hits[0]?.excerpt ?? null,
    },
    links: [...internal],
    text,
  };
}
