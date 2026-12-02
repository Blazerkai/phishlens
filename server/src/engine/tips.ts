import type { ImprovementTip, Indicator, InvestigationArtifacts, MailLinkClassification } from '@phishlens/shared';

type Tip = Omit<ImprovementTip, 'indicatorIds'> & { codes?: string[] };

/** Owner-side fixes keyed by the indicator that reveals the gap. */
const OWNER_BY_CODE: Record<string, Tip> = {
  DNS_NO_DMARC: { audience: 'owner', area: 'email', priority: 'high', title: 'Publish a DMARC record', detail: 'Add a TXT record at _dmarc.<domain>, starting with "v=DMARC1; p=none; rua=mailto:…" to collect reports, then move to p=quarantine and p=reject once legitimate senders align. Without it anyone can send mail as your domain.' },
  DNS_DMARC_MONITOR_ONLY: { audience: 'owner', area: 'email', priority: 'medium', title: 'Enforce DMARC (p=quarantine or p=reject)', detail: 'Your DMARC policy only monitors (p=none), so spoofed mail is still delivered. After checking the aggregate reports, raise the policy to quarantine, then reject.' },
  DNS_NO_SPF: { audience: 'owner', area: 'email', priority: 'high', title: 'Publish an SPF record', detail: 'Add a TXT record "v=spf1 include:<your mail provider> -all" listing every service that sends mail for the domain. If the domain sends no mail at all, publish "v=spf1 -all".' },
  DNS_SPF_PASS_ALL: { audience: 'owner', area: 'email', priority: 'high', title: 'Remove "+all" from SPF', detail: '"+all" authorises every server on the internet to send as your domain. Replace it with "-all" (or "~all" while testing).' },
  DNS_SPF_MULTIPLE: { audience: 'owner', area: 'email', priority: 'high', title: 'Merge your SPF records into one', detail: 'Multiple SPF records make SPF fail with a permanent error (RFC 7208). Combine them into a single v=spf1 record.' },
  DNS_SENDER_NO_MX: { audience: 'owner', area: 'email', priority: 'low', title: 'Publish MX records or a null MX', detail: 'A domain that sends mail should be able to receive replies and bounces. If it never receives mail, publish a null MX ("0 .") to say so explicitly.' },
  TLS_EXPIRED: { audience: 'owner', area: 'transport', priority: 'high', title: 'Renew the expired TLS certificate', detail: 'Browsers block the site with a full-page warning. Renew it now and automate renewal (ACME / Let’s Encrypt or your CA’s auto-renew).' },
  TLS_EXPIRES_SOON: { audience: 'owner', area: 'transport', priority: 'medium', title: 'Renew the TLS certificate soon', detail: 'The certificate expires within days. Automate renewal so this never becomes an outage.' },
  TLS_HOSTNAME_MISMATCH: { audience: 'owner', area: 'transport', priority: 'high', title: 'Serve a certificate that covers this hostname', detail: 'The certificate does not list this hostname, so browsers show a warning. Add the name to the certificate’s SANs or use a wildcard that covers it.' },
  TLS_SELF_SIGNED: { audience: 'owner', area: 'transport', priority: 'high', title: 'Replace the self-signed certificate', detail: 'Use a certificate from a public CA (free via Let’s Encrypt) so visitors are not trained to click through warnings.' },
  TLS_UNTRUSTED_CHAIN: { audience: 'owner', area: 'transport', priority: 'high', title: 'Fix the certificate chain', detail: 'Install the intermediate certificates with the server certificate (the "full chain" file) so every client can verify it.' },
  TLS_LEGACY_PROTOCOL: { audience: 'owner', area: 'transport', priority: 'medium', title: 'Disable TLS 1.0 / 1.1', detail: 'Allow only TLS 1.2 and 1.3. The old versions are deprecated (RFC 8996) and fail modern compliance checks.' },
  TRANSPORT_HTTP_CONTENT: { audience: 'owner', area: 'transport', priority: 'high', title: 'Serve the site over HTTPS only', detail: 'Content is delivered over plain HTTP, readable and modifiable by anyone on the network. Redirect all HTTP requests to HTTPS with a 301.' },
  TRANSPORT_HTTP_FIRST_REQUEST: { audience: 'owner', area: 'transport', priority: 'low', title: 'Link and advertise the https:// address', detail: 'The first request goes over HTTP before being upgraded. Use https:// in links and campaigns, and enable HSTS so browsers skip the insecure hop.' },
  TRANSPORT_HSTS_DISABLED: { audience: 'owner', area: 'transport', priority: 'medium', title: 'Re-enable HSTS', detail: 'max-age=0 tells browsers to forget HSTS. Send "Strict-Transport-Security: max-age=31536000; includeSubDomains".' },
  SITE_PASSWORD_OVER_HTTP: { audience: 'owner', area: 'security', priority: 'high', title: 'Move login forms to HTTPS', detail: 'Passwords submitted over HTTP can be read by anyone on the network, and browsers flag such forms as "Not secure".' },
  SITE_SENSITIVE_FORM_OFFSITE: { audience: 'owner', area: 'security', priority: 'medium', title: 'Keep credential forms on your own domain', detail: 'Forms that collect passwords or card data post to another domain, which is exactly what phishing kits do and confuses users and scanners. Post to your own origin, or use your identity/payment provider’s hosted page.' },
  SITE_PAYMENT_CARD_FORM: { audience: 'owner', area: 'security', priority: 'medium', title: 'Use hosted payment fields for card data', detail: 'Collecting raw card numbers and CVVs in your own form puts you in full PCI DSS scope. Hosted fields or a hosted checkout from your payment provider remove that burden.' },
  SITE_OBFUSCATED_SCRIPT: { audience: 'owner', area: 'security', priority: 'medium', title: 'Audit the obfuscated inline script', detail: 'Self-decoding script (eval/atob) is a common sign of a compromised site or injected skimmer. Check where it came from; legitimate code does not need it.' },
  SITE_HIDDEN_IFRAME: { audience: 'owner', area: 'security', priority: 'medium', title: 'Investigate the hidden third-party iframe', detail: 'Invisible iframes to other domains are a classic sign of injected malware or traffic theft. Remove it unless you put it there on purpose.' },
  SITE_ANTI_ANALYSIS: { audience: 'owner', area: 'security', priority: 'low', title: 'Remove right-click / dev-tools blocking', detail: 'It does not protect your content, frustrates users, and makes security scanners treat the site as suspicious.' },
  SITE_BRAND_ASSET_HOTLINK: { audience: 'owner', area: 'security', priority: 'low', title: 'Host brand assets yourself', detail: 'Loading another brand’s logos directly from its servers looks like a cloned page to scanners. Host the assets you are licensed to use yourself.' },
  RDAP_ON_HOLD: { audience: 'owner', area: 'registration', priority: 'high', title: 'Resolve the registry hold on the domain', detail: 'A client/server hold usually means the registrar suspended the domain (abuse report, unpaid, or verification). Contact your registrar.' },
};

const SECURITY_HEADER_TIPS: Record<string, Omit<Tip, 'audience' | 'area'>> = {
  'strict-transport-security': { priority: 'medium', title: 'Send Strict-Transport-Security', detail: 'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" so browsers never fall back to HTTP.' },
  'content-security-policy': { priority: 'medium', title: 'Add a Content-Security-Policy', detail: 'A CSP limits where scripts can load from and is the main defence against injected skimmers and XSS. Start with Content-Security-Policy-Report-Only to find what breaks.' },
  'x-content-type-options': { priority: 'low', title: 'Send X-Content-Type-Options: nosniff', detail: 'Stops browsers from guessing content types, which closes a class of script-injection tricks.' },
  'x-frame-options': { priority: 'low', title: 'Prevent framing (clickjacking)', detail: 'Send "X-Frame-Options: DENY" or a CSP frame-ancestors directive so other sites cannot embed your pages invisibly.' },
  'referrer-policy': { priority: 'low', title: 'Set a Referrer-Policy', detail: '"Referrer-Policy: strict-origin-when-cross-origin" stops full URLs (which may contain tokens) leaking to other sites.' },
};

const SEO_TIPS: [RegExp, Omit<Tip, 'audience' | 'area'>][] = [
  [/^Missing <title>/, { priority: 'high', title: 'Add a page title', detail: 'The title is the headline in search results and browser tabs. Write a unique, descriptive title of 50–60 characters.' }],
  [/^Title is \d+ characters/, { priority: 'low', title: 'Shorten the page title', detail: 'Search engines truncate titles near 60 characters; put the important words first.' }],
  [/^Title is very short/, { priority: 'low', title: 'Make the page title more descriptive', detail: 'A very short title wastes the most visible line in search results. Describe the page and the brand in 50–60 characters.' }],
  [/^Missing meta description/, { priority: 'medium', title: 'Add a meta description', detail: 'Write a 120–160 character summary; search engines often show it under the title and it drives click-through.' }],
  [/^Meta description is \d+/, { priority: 'low', title: 'Shorten the meta description', detail: 'Keep it under about 160 characters so it is not cut off in results.' }],
  [/^No <h1>/, { priority: 'medium', title: 'Add one <h1> heading', detail: 'A single main heading tells users and search engines what the page is about.' }],
  [/<h1> headings$/, { priority: 'low', title: 'Use a single <h1>', detail: 'Several h1 headings dilute the page topic; keep one and demote the rest to h2/h3.' }],
  [/noindex/, { priority: 'high', title: 'Remove "noindex" if the page should be found', detail: 'The page tells search engines not to index it, so it cannot rank at all. Remove the robots noindex meta tag unless that is intended.' }],
  [/^No canonical URL/, { priority: 'low', title: 'Declare a canonical URL', detail: 'Add <link rel="canonical" href="https://…"> so search engines merge duplicate URLs (www/non-www, tracking parameters) into one.' }],
  [/^No language declared/, { priority: 'low', title: 'Declare the page language', detail: 'Add lang="en" (or your language) to the <html> tag; it helps search engines, translation and screen readers.' }],
  [/^No robots\.txt/, { priority: 'low', title: 'Publish a robots.txt', detail: 'A robots.txt with a Sitemap: line helps crawlers find your content efficiently.' }],
  [/^No sitemap\.xml/, { priority: 'medium', title: 'Publish a sitemap.xml', detail: 'List your important URLs in /sitemap.xml and submit it in Google Search Console and Bing Webmaster Tools.' }],
];

/**
 * Practical, deterministic advice. Reader tips depend on the classification;
 * owner tips are only given when the site is not classified as phishing (there
 * is nothing to "improve" about a credential-harvesting page).
 */
export function improvementTips(args: { indicators: Indicator[]; artifacts: InvestigationArtifacts | null; classification: MailLinkClassification | null | undefined }): ImprovementTip[] {
  const { indicators, artifacts, classification: c } = args;
  const out: ImprovementTip[] = [];
  const ids = (codes: string[]) => indicators.filter((i) => codes.includes(i.code)).map((i) => i.id).slice(0, 5);
  const has = (code: string) => indicators.some((i) => i.code === code);
  const reader = (priority: ImprovementTip['priority'], title: string, detail: string, codes: string[] = []) => out.push({ audience: 'reader', area: 'safety', priority, title, detail, indicatorIds: ids(codes) });

  // --- Reader -------------------------------------------------------------------
  const mail = c?.subject === 'mail' || c?.subject === 'mail and links';
  switch (c?.label) {
    case 'phishing':
      reader('high', 'Do not click, reply, or enter anything', mail ? 'Delete the message or move it to junk. Do not open attachments or call numbers in it.' : 'Close the page. Do not type passwords, card numbers or codes into it.');
      reader('high', 'Report it', mail ? 'Use your mail client’s "Report phishing" button, forward it to your IT/security team, and to reportphishing@apwg.org. Reporting gets it blocked for others.' : 'Report the URL at safebrowsing.google.com/safebrowsing/report_phish/ and to your IT/security team.');
      reader('high', 'If you already entered details, act now', 'Change that password (and anywhere you reused it), revoke active sessions, enable multi-factor authentication, and call your bank if you entered card or bank details.');
      break;
    case 'suspicious':
      reader('high', 'Verify through a channel you already trust', 'Do not use the links or phone numbers in it. Open the organisation’s site by typing its address yourself, or call a number from your card or a previous bill.');
      reader('medium', 'Report it if you are unsure', 'Forward it to your IT/security team; they can check it against other reports.');
      break;
    case 'spam':
      reader('medium', 'Mark it as spam and delete it', 'This trains your filter. Do not reply or click "unsubscribe" in unsolicited mail from senders you never signed up with — it confirms your address is active.', ['MESSAGE_SPAM_BULK_FOOTER']);
      if (has('MESSAGE_SPAM_SCAM_OFFER') || has('MESSAGE_REWARD_LURE')) reader('high', 'Do not pay or share details for the offer', 'Prizes, easy-money schemes and miracle products are scams; any "fee" or "verification" payment is lost.', ['MESSAGE_SPAM_SCAM_OFFER', 'MESSAGE_REWARD_LURE']);
      break;
    case 'legitimate':
      reader('low', 'Still check before acting on requests', 'Legitimate senders and sites get compromised. For payment changes or password resets you did not request, confirm through a known channel.');
      if (has('MESSAGE_SPAM_BULK_FOOTER')) reader('low', 'Unsubscribe if you no longer want it', 'This looks like genuine bulk mail from an authenticated sender, so its unsubscribe link is reasonable to use.', ['MESSAGE_SPAM_BULK_FOOTER']);
      break;
    default:
      reader('medium', 'Treat it with caution', 'There was not enough evidence to decide. Verify the sender or site independently before clicking or entering anything.');
  }
  if (mail) reader('low', 'Turn on multi-factor authentication', 'MFA (preferably an authenticator app or passkey) stops most account takeovers even when a password is phished.');

  // --- Owner (not for phishing) ------------------------------------------------------
  if (c?.label !== 'phishing') {
    const seen = new Set<string>();
    for (const i of indicators) {
      const t = OWNER_BY_CODE[i.code];
      if (!t || seen.has(t.title)) continue;
      seen.add(t.title);
      out.push({ audience: t.audience, area: t.area, priority: t.priority, title: t.title, detail: t.detail, indicatorIds: ids([i.code]) });
    }
    for (const crawl of artifacts?.siteCrawls ?? []) {
      if (crawl.status !== 'completed') continue;
      const https = crawl.origin.startsWith('https:');
      for (const h of crawl.securityHeaders) {
        const t = SECURITY_HEADER_TIPS[h.name];
        if (!t || h.value || (h.name === 'strict-transport-security' && !https) || seen.has(t.title)) continue;
        seen.add(t.title);
        out.push({ audience: 'owner', area: 'security', ...t, detail: `${crawl.hostname}: ${t.detail}`, indicatorIds: [] });
      }
      if (!crawl.securityTxt && !seen.has('security.txt')) {
        seen.add('security.txt');
        out.push({ audience: 'owner', area: 'security', priority: 'low', title: 'Publish /.well-known/security.txt', detail: `${crawl.hostname}: tell researchers how to report vulnerabilities (RFC 9116) — at minimum a Contact: line and an Expires: date.`, indicatorIds: [] });
      }
      for (const issue of crawl.seo?.issues ?? []) {
        const hit = SEO_TIPS.find(([re]) => re.test(issue));
        if (!hit || seen.has(hit[1].title)) continue;
        seen.add(hit[1].title);
        out.push({ audience: 'owner', area: 'seo', ...hit[1], detail: `${crawl.hostname}: ${hit[1].detail} (found: ${issue})`, indicatorIds: ids(['SITE_SEO_PROFILE']) });
      }
    }
  }
  const rank = { high: 0, medium: 1, low: 2 };
  return out.sort((a, b) => (a.audience === b.audience ? 0 : a.audience === 'reader' ? -1 : 1) || rank[a.priority] - rank[b.priority]);
}
