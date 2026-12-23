import dns from "dns";

const dnsPromises = dns.promises;

export type AuthVerdict = "PASS" | "FAIL" | "SOFTFAIL" | "NEUTRAL" | "NONE" | "TEMPERROR" | "PERMERROR" | "UNKNOWN";

export interface EmailAuthCheck {
  protocol: "SPF" | "DKIM" | "DMARC";
  status: AuthVerdict;
  headerEvidence: string;
  dnsRecordFound: boolean;
  dnsRecordSnippet?: string;
  policy?: string;
  selector?: string;
  domain?: string;
  details: string;
}

export interface SpoofingFlag {
  type:
    | "DISPLAY_NAME_BRAND_SPOOF"
    | "DISPLAY_NAME_EMAIL_INJECTION"
    | "REPLY_TO_MISMATCH"
    | "RETURN_PATH_MISMATCH"
    | "EXECUTIVE_FREE_WEBMAIL"
    | "PUNYCODE_HOMOGLYPH"
    | "TYPOSQUAT_DOMAIN"
    | "LINK_TEXT_MISMATCH";
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  title: string;
  evidence: string;
}

export interface ExtractedLink {
  url: string;
  domain: string;
  anchorText?: string;
  textDomainMismatch: boolean;
  riskScore: number;
  classification: "SAFE" | "SUSPICIOUS" | "PHISHING";
  reasons: string[];
}

export interface EmailAttachmentInfo {
  filename: string;
  contentType: string;
  riskLevel: "SAFE" | "MEDIUM" | "HIGH" | "CRITICAL";
  reason: string;
}

export interface EmailAnalysisResult {
  id: string;
  userEmail: string;
  filename: string;
  analyzedAt: string;
  verdict: "SAFE" | "SUSPICIOUS" | "PHISHING";
  riskScore: number;
  confidence: number;
  headers: {
    fromRaw: string;
    fromDisplayName: string;
    fromAddress: string;
    fromDomain: string;
    replyToRaw: string;
    replyToAddress: string;
    replyToDomain: string;
    returnPathRaw: string;
    returnPathDomain: string;
    toRaw: string;
    subject: string;
    date: string;
    messageId: string;
    relayCount: number;
  };
  authChecks: {
    spf: EmailAuthCheck;
    dkim: EmailAuthCheck;
    dmarc: EmailAuthCheck;
  };
  spoofingFlags: SpoofingFlag[];
  links: ExtractedLink[];
  attachments: EmailAttachmentInfo[];
  urgencySignals: string[];
  summary: string;
  recommendations: string[];
  rawHeadersPreview: string;
}

const BRAND_DOMAINS: Array<{ name: string; keywords: string[]; officialDomains: string[] }> = [
  { name: "PayPal", keywords: ["paypal"], officialDomains: ["paypal.com", "paypalobjects.com"] },
  { name: "Microsoft", keywords: ["microsoft", "office 365", "office365", "outlook", "azure", "onedrive"], officialDomains: ["microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"] },
  { name: "Apple", keywords: ["apple", "icloud", "apple id"], officialDomains: ["apple.com", "icloud.com"] },
  { name: "Google", keywords: ["google", "gmail", "google workspace", "google drive"], officialDomains: ["google.com", "gmail.com", "youtube.com"] },
  { name: "Amazon", keywords: ["amazon", "aws", "prime"], officialDomains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"] },
  { name: "Netflix", keywords: ["netflix"], officialDomains: ["netflix.com"] },
  { name: "Chase", keywords: ["chase bank", "jpmorgan", "chase"], officialDomains: ["chase.com", "jpmorgan.com"] },
  { name: "Bank of America", keywords: ["bank of america", "bofa"], officialDomains: ["bankofamerica.com"] },
  { name: "Wells Fargo", keywords: ["wells fargo", "wellsfargo"], officialDomains: ["wellsfargo.com"] },
  { name: "DHL", keywords: ["dhl"], officialDomains: ["dhl.com", "dhl.de"] },
  { name: "FedEx", keywords: ["fedex"], officialDomains: ["fedex.com"] },
  { name: "IRS", keywords: ["internal revenue", "irs tax", "irs gov"], officialDomains: ["irs.gov"] },
  { name: "LinkedIn", keywords: ["linkedin"], officialDomains: ["linkedin.com"] },
  { name: "Meta / Facebook", keywords: ["facebook", "instagram", "meta security"], officialDomains: ["facebook.com", "meta.com", "instagram.com", "fb.com"] },
  { name: "Stripe", keywords: ["stripe"], officialDomains: ["stripe.com"] },
  { name: "Binance", keywords: ["binance"], officialDomains: ["binance.com"] },
  { name: "Coinbase", keywords: ["coinbase"], officialDomains: ["coinbase.com"] },
];

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
  "aol.com", "proton.me", "protonmail.com", "yandex.com", "mail.com", "icloud.com",
]);

const EXEC_ROLE_TERMS = [
  "ceo", "cfo", "cto", "president", "director", "vp", "executive",
  "payroll", "finance", "accounts payable", "human resources", "hr department",
  "it support", "it helpdesk", "security team", "admin", "administrator",
];

const URGENCY_PATTERNS = [
  { label: "Account suspension threat", regex: /\b(account\s+(has\s+been\s+|will\s+be\s+)?(suspended|locked|disabled|terminated|restricted|closed))\b/i },
  { label: "Immediate verification demand", regex: /\b(verify\s+(your\s+)?(account|identity|email|password|payment)\s+(immediately|now|within\s+\d+\s+hours?))\b/i },
  { label: "Artificial time pressure", regex: /\b(urgent|final\s+notice|act\s+now|within\s+24\s+hours|expires?\s+today|immediate\s+action\s+required)\b/i },
  { label: "Financial / wire transfer request", regex: /\b(wire\s+transfer|gift\s+cards?|urgent\s+invoice|updated\s+bank\s+details|overdue\s+payment|crypto\s+wallet)\b/i },
  { label: "Credential reset lure", regex: /\b(password\s+expir|unusual\s+sign[- ]?in|unauthorized\s+login|confirm\s+your\s+credentials)\b/i },
];

const SUSPICIOUS_URL_KEYWORDS = [
  "login", "verify", "verification", "account", "update", "secure", "password",
  "bank", "wallet", "payment", "confirm", "signin", "credential", "security",
  "apple", "netflix", "paypal", "microsoft", "invoice", "auth",
];

const RISKY_TLDS = [".tk", ".cf", ".ga", ".ml", ".gq", ".xyz", ".top", ".icu", ".win", ".pw", ".vip", ".click", ".zip"];
const DANGEROUS_EXTS = [".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".iso", ".img", ".msi", ".dll", ".jar", ".lnk", ".pif"];
const MACRO_EXTS = [".docm", ".xlsm", ".pptm", ".dotm", ".html", ".htm", ".svg"];

function isValidDomain(domain: string): boolean {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(domain);
}

function getBaseDomain(host: string): string {
  const clean = host.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;
  // Handle simple ccSLDs like .co.uk, .com.au, .org.in
  const lastTwo = parts.slice(-2).join(".");
  if (["co.uk", "org.uk", "ac.uk", "com.au", "co.in", "gov.in", "ac.in", "co.jp"].includes(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

function matchesOfficialDomain(domain: string, officialList: string[]): boolean {
  const d = domain.toLowerCase();
  return officialList.some((off) => d === off || d.endsWith(`.${off}`));
}

function parseAddress(raw: string): { displayName: string; email: string; domain: string } {
  const trimmed = (raw || "").trim();
  // Match: "Display Name" <user@domain> or Display Name <user@domain>
  const angleMatch = trimmed.match(/^(.*?)\s*<([^<>@\s]+@[^<>@\s]+)>/);
  if (angleMatch) {
    const displayName = angleMatch[1].replace(/^["']|["']$/g, "").trim();
    const email = angleMatch[2].trim().toLowerCase();
    const domain = (email.split("@")[1] || "").replace(/[^a-z0-9.-]/gi, "");
    return { displayName, email, domain };
  }
  const bareMatch = trimmed.match(/([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/i);
  if (bareMatch) {
    const email = bareMatch[1].toLowerCase();
    const domain = email.split("@")[1] || "";
    return { displayName: "", email, domain };
  }
  return { displayName: trimmed, email: "", domain: "" };
}

function parseHeaders(rawEmail: string): { headers: Record<string, string[]>; rawHeaderBlock: string; body: string } {
  const normalized = rawEmail.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const splitIdx = normalized.search(/\n\n/);
  const rawHeaderBlock = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const body = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : "";

  // RFC 5322 header unfolding: join lines starting with whitespace to previous header
  const unfoldedLines: string[] = [];
  for (const line of rawHeaderBlock.split("\n")) {
    if (/^[ \t]+/.test(line) && unfoldedLines.length > 0) {
      unfoldedLines[unfoldedLines.length - 1] += " " + line.trim();
    } else if (line.trim().length > 0) {
      unfoldedLines.push(line);
    }
  }

  const headers: Record<string, string[]> = {};
  for (const line of unfoldedLines) {
    const colonIdx = line.indexOf(":");
    if (colonIdx > 0) {
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      if (!headers[key]) headers[key] = [];
      headers[key].push(val);
    }
  }

  return { headers, rawHeaderBlock: rawHeaderBlock.slice(0, 6000), body };
}

function mapAuthVerdict(raw?: string): AuthVerdict {
  const v = (raw || "").toLowerCase();
  if (v === "pass") return "PASS";
  if (v === "fail" || v === "hardfail") return "FAIL";
  if (v === "softfail") return "SOFTFAIL";
  if (v === "neutral") return "NEUTRAL";
  if (v === "none") return "NONE";
  if (v === "temperror") return "TEMPERROR";
  if (v === "permerror") return "PERMERROR";
  return "UNKNOWN";
}

async function resolveTxtWithTimeout(hostname: string, timeoutMs = 1500): Promise<string[]> {
  if (!hostname || !isValidDomain(hostname)) return [];
  // Block private/local names
  const lower = hostname.toLowerCase();
  if (lower === "localhost" || lower.endsWith(".local") || lower.endsWith(".lan") || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(lower)) {
    return [];
  }
  try {
    const lookup = dnsPromises.resolveTxt(hostname).then((records) => records.map((r) => r.join("")));
    const timer = new Promise<string[]>((resolve) => setTimeout(() => resolve([]), timeoutMs));
    return await Promise.race([lookup, timer]);
  } catch {
    return [];
  }
}

function scoreUrl(rawUrl: string): { score: number; classification: "SAFE" | "SUSPICIOUS" | "PHISHING"; reasons: string[]; domain: string } {
  const reasons: string[] = [];
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { score: 20, classification: "SAFE", reasons: ["Malformed URL"], domain: rawUrl };
  }
  const hostname = parsed.hostname.toLowerCase();
  let score = 8;

  if (parsed.protocol !== "https:") {
    score += 22;
    reasons.push("Insecure HTTP protocol");
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    score += 32;
    reasons.push("Uses raw IP address instead of domain");
  }
  if (hostname.includes("xn--")) {
    score += 30;
    reasons.push("Contains punycode / internationalized homoglyph");
  }
  if ((hostname.match(/\./g) || []).length > 3) {
    score += 18;
    reasons.push("Excessive subdomains");
  }
  if ((hostname.match(/-/g) || []).length > 2) {
    score += 14;
    reasons.push("Multiple hyphens in hostname");
  }
  if (rawUrl.length > 80) {
    score += 12;
    reasons.push("Unusually long URL");
  }
  if (RISKY_TLDS.some((tld) => hostname.endsWith(tld))) {
    score += 22;
    reasons.push("High-risk top-level domain");
  }

  let kwCount = 0;
  const lowerUrl = rawUrl.toLowerCase();
  for (const kw of SUSPICIOUS_URL_KEYWORDS) {
    if (lowerUrl.includes(kw)) kwCount++;
  }
  if (kwCount > 0) {
    score += Math.min(45, kwCount * 16);
    reasons.push(`${kwCount} credential/brand keyword(s)`);
  }

  score = Math.min(100, Math.max(2, score));
  const classification = score >= 65 ? "PHISHING" : score >= 35 ? "SUSPICIOUS" : "SAFE";
  return { score, classification, reasons, domain: hostname };
}

function normalizeTyposquat(str: string): string {
  return str
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

function extractLinksFromBody(body: string): ExtractedLink[] {
  const found = new Map<string, ExtractedLink>();

  // 1. Safe regex extraction from HTML anchor tags (never parsed/rendered as HTML in DOM)
  const anchorRegex = /<a\b[^>]*href\s*=\s*["'](https?:\/\/[^"'\s>]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = anchorRegex.exec(body)) !== null && found.size < 20) {
    const url = m[1].trim();
    const rawText = m[2].replace(/<[^>]+>/g, "").trim();
    const evaluated = scoreUrl(url);

    let textDomainMismatch = false;
    const textDomainMatch = rawText.match(/^(?:https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,})(?:\/|$)/i);
    if (textDomainMatch) {
      const visibleBase = getBaseDomain(textDomainMatch[1]);
      const actualBase = getBaseDomain(evaluated.domain);
      if (visibleBase && actualBase && visibleBase !== actualBase) {
        textDomainMismatch = true;
        evaluated.score = Math.min(100, evaluated.score + 35);
        evaluated.classification = "PHISHING";
        evaluated.reasons.push(`Displayed link domain (${visibleBase}) differs from target (${actualBase})`);
      }
    }

    found.set(url, {
      url,
      domain: evaluated.domain,
      anchorText: rawText.slice(0, 120) || undefined,
      textDomainMismatch,
      riskScore: evaluated.score,
      classification: evaluated.classification,
      reasons: evaluated.reasons,
    });
  }

  // 2. Plain-text URLs
  const plainUrlRegex = /https?:\/\/[^\s<>"')\]}]+/gi;
  while ((m = plainUrlRegex.exec(body)) !== null && found.size < 25) {
    const url = m[0].replace(/[.,;:!?]+$/, "");
    if (!found.has(url)) {
      const evaluated = scoreUrl(url);
      found.set(url, {
        url,
        domain: evaluated.domain,
        textDomainMismatch: false,
        riskScore: evaluated.score,
        classification: evaluated.classification,
        reasons: evaluated.reasons,
      });
    }
  }

  return Array.from(found.values()).sort((a, b) => b.riskScore - a.riskScore).slice(0, 15);
}

function extractAttachments(rawEmail: string): EmailAttachmentInfo[] {
  const attachments: EmailAttachmentInfo[] = [];
  const seen = new Set<string>();
  const fileRegex = /(?:filename\*?=(?:UTF-8'')?["']?([^"';\r\n]+)["']?|name=["']?([^"';\r\n]+\.[a-z0-9]{1,6})["']?)/gi;
  let m: RegExpExecArray | null;
  while ((m = fileRegex.exec(rawEmail)) !== null && attachments.length < 15) {
    const rawName = (m[1] || m[2] || "").trim();
    if (!rawName || seen.has(rawName.toLowerCase())) continue;
    seen.add(rawName.toLowerCase());

    const lower = rawName.toLowerCase();
    const parts = lower.split(".");
    const ext = parts.length > 1 ? "." + parts[parts.length - 1] : "";
    const hasDoubleExt = parts.length >= 3 && [".pdf", ".doc", ".docx", ".xls", ".jpg", ".png", ".txt"].includes("." + parts[parts.length - 2]);

    let riskLevel: EmailAttachmentInfo["riskLevel"] = "SAFE";
    let reason = "Standard document/media extension";

    if (DANGEROUS_EXTS.includes(ext)) {
      riskLevel = "CRITICAL";
      reason = `Executable or script attachment (${ext}) poses direct malware delivery risk`;
    } else if (hasDoubleExt && (DANGEROUS_EXTS.includes(ext) || MACRO_EXTS.includes(ext))) {
      riskLevel = "CRITICAL";
      reason = `Suspicious double extension masquerading as a benign file (${rawName})`;
    } else if (MACRO_EXTS.includes(ext)) {
      riskLevel = "HIGH";
      reason = `Macro-enabled or active HTML/SVG attachment (${ext}) commonly used in phishing`;
    } else if ([".zip", ".rar", ".7z", ".gz"].includes(ext)) {
      riskLevel = "MEDIUM";
      reason = "Archive attachment may conceal password-protected or nested payloads";
    }

    attachments.push({
      filename: rawName.slice(0, 120),
      contentType: ext ? ext.slice(1).toUpperCase() : "UNKNOWN",
      riskLevel,
      reason,
    });
  }
  return attachments;
}

export async function analyzeEmailContent(
  rawEmail: string,
  filename: string,
  userEmail: string,
  performLiveDns = true
): Promise<EmailAnalysisResult> {
  const { headers, rawHeaderBlock, body } = parseHeaders(rawEmail);

  const fromRaw = headers["from"]?.[0] || "";
  const replyToRaw = headers["reply-to"]?.[0] || "";
  const returnPathRaw = headers["return-path"]?.[0] || "";
  const toRaw = headers["to"]?.[0] || "";
  const subject = headers["subject"]?.[0] || "(No Subject)";
  const date = headers["date"]?.[0] || new Date().toISOString();
  const messageId = headers["message-id"]?.[0] || "";
  const relayCount = (headers["received"] || []).length;

  const fromParsed = parseAddress(fromRaw);
  const replyToParsed = parseAddress(replyToRaw);
  const returnPathParsed = parseAddress(returnPathRaw);

  const authResultsJoined = (headers["authentication-results"] || []).join(" ; ");
  const receivedSpfJoined = (headers["received-spf"] || []).join(" ; ");
  const dkimSigRaw = (headers["dkim-signature"] || [])[0] || "";

  // Extract DKIM signing domain & selector
  const dkimDomainMatch = dkimSigRaw.match(/\bd=([a-z0-9.-]+)/i);
  const dkimSelectorMatch = dkimSigRaw.match(/\bs=([a-z0-9._-]+)/i);
  const dkimDomain = dkimDomainMatch?.[1]?.toLowerCase() || fromParsed.domain;
  const dkimSelector = dkimSelectorMatch?.[1] || "";

  // Parse header auth results
  const spfMatch =
    authResultsJoined.match(/\bspf=([a-z]+)/i) ||
    receivedSpfJoined.match(/^\s*([a-z]+)/i);
  const dkimMatch = authResultsJoined.match(/\bdkim=([a-z]+)/i);
  const dmarcMatch = authResultsJoined.match(/\bdmarc=([a-z]+)/i);

  const spfStatus: AuthVerdict = spfMatch ? mapAuthVerdict(spfMatch[1]) : (receivedSpfJoined ? "UNKNOWN" : "NONE");
  const dkimStatus: AuthVerdict = dkimMatch ? mapAuthVerdict(dkimMatch[1]) : (dkimSigRaw ? "UNKNOWN" : "NONE");
  const dmarcStatus: AuthVerdict = dmarcMatch ? mapAuthVerdict(dmarcMatch[1]) : "NONE";

  // Live DNS TXT verification (fast timeout, safe fail-open)
  let spfTxt: string[] = [];
  let dkimTxt: string[] = [];
  let dmarcTxt: string[] = [];
  const checkDomain = returnPathParsed.domain || fromParsed.domain;

  if (performLiveDns && checkDomain) {
    const [sRec, kRec, dRec] = await Promise.all([
      resolveTxtWithTimeout(checkDomain),
      dkimSelector && dkimDomain ? resolveTxtWithTimeout(`${dkimSelector}._domainkey.${dkimDomain}`) : Promise.resolve([]),
      fromParsed.domain ? resolveTxtWithTimeout(`_dmarc.${getBaseDomain(fromParsed.domain)}`) : Promise.resolve([]),
    ]);
    spfTxt = sRec.filter((r) => r.toLowerCase().includes("v=spf1"));
    dkimTxt = kRec.filter((r) => r.toLowerCase().includes("v=dkim1") || r.toLowerCase().includes("p="));
    dmarcTxt = dRec.filter((r) => r.toLowerCase().includes("v=dmarc1"));
  }

  const dmarcPolicyFromTxt = dmarcTxt[0]?.match(/\bp=(none|quarantine|reject)/i)?.[1]?.toLowerCase();
  const dmarcPolicyFromHeader = authResultsJoined.match(/\bp=(none|quarantine|reject)/i)?.[1]?.toLowerCase();
  const dmarcPolicy = dmarcPolicyFromTxt || dmarcPolicyFromHeader;

  const spfCheck: EmailAuthCheck = {
    protocol: "SPF",
    status: spfStatus,
    headerEvidence: spfMatch ? (authResultsJoined.match(/spf=[^;]+/i)?.[0] || receivedSpfJoined.slice(0, 120)) : "No SPF header present",
    dnsRecordFound: spfTxt.length > 0,
    dnsRecordSnippet: spfTxt[0]?.slice(0, 160),
    domain: checkDomain,
    details:
      spfStatus === "PASS"
        ? "Sending IP is authorized by the domain's SPF policy."
        : spfStatus === "FAIL" || spfStatus === "SOFTFAIL"
        ? `SPF ${spfStatus}: sending server is not authorized to send for ${checkDomain || "this domain"}.`
        : spfTxt.length > 0
        ? "No Authentication-Results SPF verdict in header; live DNS confirmed an SPF record exists."
        : "No SPF header verdict or published SPF DNS record found.",
  };

  const dkimCheck: EmailAuthCheck = {
    protocol: "DKIM",
    status: dkimStatus,
    headerEvidence: dkimMatch
      ? (authResultsJoined.match(/dkim=[^;]+/i)?.[0] || "dkim header detected")
      : dkimSigRaw
      ? `DKIM-Signature present (d=${dkimDomain}, s=${dkimSelector || "unknown"})`
      : "No DKIM signature or verdict header present",
    dnsRecordFound: dkimTxt.length > 0,
    dnsRecordSnippet: dkimTxt[0]?.slice(0, 160),
    domain: dkimDomain,
    selector: dkimSelector || undefined,
    details:
      dkimStatus === "PASS"
        ? `Cryptographic signature passed for ${dkimDomain || "sender domain"}.`
        : dkimStatus === "FAIL"
        ? "DKIM signature verification failed — message headers or body may have been tampered with."
        : dkimSigRaw
        ? `Signature header present${dkimTxt.length > 0 ? " and public key verified in DNS" : ""}; relay verdict not embedded.`
        : "Message is unsigned (no DKIM-Signature header).",
  };

  const dmarcCheck: EmailAuthCheck = {
    protocol: "DMARC",
    status: dmarcStatus,
    headerEvidence: dmarcMatch ? (authResultsJoined.match(/dmarc=[^;]+/i)?.[0] || "dmarc header detected") : "No DMARC verdict header present",
    dnsRecordFound: dmarcTxt.length > 0,
    dnsRecordSnippet: dmarcTxt[0]?.slice(0, 160),
    policy: dmarcPolicy,
    domain: fromParsed.domain ? getBaseDomain(fromParsed.domain) : "",
    details:
      dmarcStatus === "PASS"
        ? `DMARC alignment passed${dmarcPolicy ? ` (policy: p=${dmarcPolicy})` : ""}.`
        : dmarcStatus === "FAIL"
        ? `DMARC failed alignment${dmarcPolicy ? ` under policy p=${dmarcPolicy}` : ""}. High spoofing risk.`
        : dmarcTxt.length > 0
        ? `No relay DMARC verdict header; domain publishes p=${dmarcPolicy || "unknown"}.`
        : "No DMARC header verdict or DNS _dmarc record detected.",
  };

  // --- Display-Name Spoofing & Identity Checks ---
  const spoofingFlags: SpoofingFlag[] = [];
  const lowerDisplay = fromParsed.displayName.toLowerCase();
  const fromBase = fromParsed.domain ? getBaseDomain(fromParsed.domain) : "";

  // 1. Email address embedded inside display name
  const embeddedEmail = fromParsed.displayName.match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i);
  if (embeddedEmail) {
    const fakeDomain = getBaseDomain(embeddedEmail[1]);
    if (fromBase && fakeDomain !== fromBase) {
      spoofingFlags.push({
        type: "DISPLAY_NAME_EMAIL_INJECTION",
        severity: "CRITICAL",
        title: "Forged Email Address Inside Display Name",
        evidence: `Display name displays "${embeddedEmail[0]}" while actual sender is "${fromParsed.email}".`,
      });
    }
  }

  // 2. Brand impersonation in display name
  for (const brand of BRAND_DOMAINS) {
    const mentionsBrand = brand.keywords.some((kw) => lowerDisplay.includes(kw));
    if (mentionsBrand && fromParsed.domain && !matchesOfficialDomain(fromParsed.domain, brand.officialDomains)) {
      spoofingFlags.push({
        type: "DISPLAY_NAME_BRAND_SPOOF",
        severity: "CRITICAL",
        title: `Display-Name Brand Spoofing (${brand.name})`,
        evidence: `Sender claims to be "${fromParsed.displayName}", but originates from unauthorized domain "${fromParsed.domain}".`,
      });
      break;
    }
  }

  // 3. Typosquat / Lookalike domain check
  if (fromParsed.domain) {
    const normDomain = normalizeTyposquat(fromBase);
    for (const brand of BRAND_DOMAINS) {
      if (matchesOfficialDomain(fromParsed.domain, brand.officialDomains)) continue;
      for (const official of brand.officialDomains) {
        const officialLabel = official.split(".")[0];
        if (officialLabel.length >= 4 && (normDomain.includes(officialLabel) || fromBase.includes(officialLabel))) {
          spoofingFlags.push({
            type: "TYPOSQUAT_DOMAIN",
            severity: "HIGH",
            title: `Lookalike / Typosquat Domain Targeting ${brand.name}`,
            evidence: `Sender domain "${fromParsed.domain}" mimics official domain "${official}".`,
          });
          break;
        }
      }
    }
  }

  // 4. Executive / department impersonation from free webmail
  if (fromBase && FREE_WEBMAIL_DOMAINS.has(fromBase)) {
    const roleHit = EXEC_ROLE_TERMS.find((t) => lowerDisplay.includes(t));
    if (roleHit) {
      spoofingFlags.push({
        type: "EXECUTIVE_FREE_WEBMAIL",
        severity: "HIGH",
        title: "Potential BEC: Executive/Dept Claim on Free Webmail",
        evidence: `Display name "${fromParsed.displayName}" references "${roleHit}" using personal provider "${fromBase}".`,
      });
    }
  }

  // 5. Punycode / Homoglyph check
  if (fromParsed.domain.includes("xn--") || /[^\x00-\x7F]/.test(fromParsed.displayName)) {
    const isPuny = fromParsed.domain.includes("xn--");
    spoofingFlags.push({
      type: "PUNYCODE_HOMOGLYPH",
      severity: isPuny ? "HIGH" : "MEDIUM",
      title: isPuny ? "Punycode / IDN Homoglyph Sender Domain" : "Non-ASCII Characters in Display Name",
      evidence: `From: "${fromRaw}". Non-ASCII or xn-- characters can disguise spoofed characters.`,
    });
  }

  // 6. Reply-To mismatch
  if (replyToParsed.domain && fromBase) {
    const replyBase = getBaseDomain(replyToParsed.domain);
    if (replyBase !== fromBase) {
      spoofingFlags.push({
        type: "REPLY_TO_MISMATCH",
        severity: "HIGH",
        title: "Reply-To Domain Mismatch",
        evidence: `From domain is "${fromBase}", but replies are redirected to "${replyToParsed.email}".`,
      });
    }
  }

  // 7. Return-Path mismatch
  if (returnPathParsed.domain && fromBase) {
    const retBase = getBaseDomain(returnPathParsed.domain);
    if (retBase !== fromBase) {
      spoofingFlags.push({
        type: "RETURN_PATH_MISMATCH",
        severity: "MEDIUM",
        title: "Return-Path (Envelope Sender) Mismatch",
        evidence: `Visible From domain is "${fromBase}", while Return-Path bounce domain is "${retBase}".`,
      });
    }
  }

  // Extract links & check href mismatches
  const links = extractLinksFromBody(body);
  const mismatchedLinks = links.filter((l) => l.textDomainMismatch);
  if (mismatchedLinks.length > 0) {
    spoofingFlags.push({
      type: "LINK_TEXT_MISMATCH",
      severity: "CRITICAL",
      title: "Deceptive Anchor Link Mismatch",
      evidence: `${mismatchedLinks.length} link(s) display a different URL than their actual destination (e.g., ${mismatchedLinks[0].domain}).`,
    });
  }

  // Extract attachments
  const attachments = extractAttachments(rawEmail);

  // Check urgency & social engineering patterns
  const textForPatterns = `${subject}\n${body.replace(/<[^>]+>/g, " ")}`;
  const urgencySignals = URGENCY_PATTERNS.filter((p) => p.regex.test(textForPatterns)).map((p) => p.label);

  // --- Unified Risk Score ---
  let riskScore = 5;
  if (spfCheck.status === "FAIL") riskScore += 22;
  else if (spfCheck.status === "SOFTFAIL") riskScore += 14;
  else if (spfCheck.status === "NONE" && !spfCheck.dnsRecordFound) riskScore += 6;

  if (dkimCheck.status === "FAIL") riskScore += 22;
  else if (dkimCheck.status === "NONE" && !dkimSigRaw) riskScore += 5;

  if (dmarcCheck.status === "FAIL") riskScore += 25;
  else if (dmarcCheck.status === "NONE" && !dmarcCheck.dnsRecordFound) riskScore += 5;

  for (const flag of spoofingFlags) {
    if (flag.severity === "CRITICAL") riskScore += 28;
    else if (flag.severity === "HIGH") riskScore += 18;
    else if (flag.severity === "MEDIUM") riskScore += 10;
    else riskScore += 5;
  }

  const phishingLinks = links.filter((l) => l.classification === "PHISHING");
  const suspiciousLinks = links.filter((l) => l.classification === "SUSPICIOUS");
  if (phishingLinks.length > 0) riskScore += Math.min(28, phishingLinks.length * 16);
  else if (suspiciousLinks.length > 0) riskScore += Math.min(12, suspiciousLinks.length * 6);

  const criticalAtt = attachments.filter((a) => a.riskLevel === "CRITICAL");
  const highAtt = attachments.filter((a) => a.riskLevel === "HIGH");
  if (criticalAtt.length > 0) riskScore += 26;
  else if (highAtt.length > 0) riskScore += 14;

  if (urgencySignals.length >= 2) riskScore += 14;
  else if (urgencySignals.length === 1) riskScore += 7;

  // Reward clean, authenticated emails with no flags
  if (
    spfCheck.status === "PASS" &&
    dkimCheck.status === "PASS" &&
    dmarcCheck.status === "PASS" &&
    spoofingFlags.length === 0 &&
    phishingLinks.length === 0 &&
    criticalAtt.length === 0
  ) {
    riskScore = Math.min(riskScore, 12);
  }

  riskScore = Math.min(100, Math.max(2, riskScore));

  const verdict: "SAFE" | "SUSPICIOUS" | "PHISHING" =
    riskScore >= 65 ? "PHISHING" : riskScore >= 35 ? "SUSPICIOUS" : "SAFE";

  const confidence = Number(Math.min(0.99, 0.8 + Math.abs(riskScore - 50) / 260).toFixed(2));

  const authSummary = `SPF=${spfCheck.status}, DKIM=${dkimCheck.status}, DMARC=${dmarcCheck.status}`;
  const summary =
    verdict === "PHISHING"
      ? `High-confidence phishing email detected (Risk ${riskScore}/100). Authentication: ${authSummary}. Identified ${spoofingFlags.length} spoofing signal(s), ${phishingLinks.length} malicious link(s), and ${urgencySignals.length} social-engineering trigger(s).`
      : verdict === "SUSPICIOUS"
      ? `Suspicious email requiring analyst review (Risk ${riskScore}/100). Authentication: ${authSummary}. Found ${spoofingFlags.length} anomaly flag(s) and ${suspiciousLinks.length + phishingLinks.length} notable link(s).`
      : `Email appears legitimate (Risk ${riskScore}/100). Authentication: ${authSummary}. No display-name spoofing, deceptive links, or dangerous attachments detected.`;

  const recommendations: string[] = [];
  if (verdict === "PHISHING") {
    recommendations.push("Quarantine this message immediately and do not click embedded links or open attachments.");
    recommendations.push("Block the sender domain and Return-Path indicator at the email security gateway.");
  }
  if (spfCheck.status === "FAIL" || dmarcCheck.status === "FAIL") {
    recommendations.push("Verify sender identity via an independent out-of-band channel (phone or internal directory).");
  }
  if (spoofingFlags.some((f) => f.type === "DISPLAY_NAME_BRAND_SPOOF" || f.type === "DISPLAY_NAME_EMAIL_INJECTION")) {
    recommendations.push("Flag sender display-name impersonation rule in your mail filter and alert targeted recipients.");
  }
  if (criticalAtt.length > 0 || highAtt.length > 0) {
    recommendations.push("Submit attachment hash to Malware Forensics before permitting any sandbox execution.");
  }
  if (recommendations.length === 0) {
    recommendations.push("No containment required; continue standard SPF/DKIM/DMARC monitoring.");
  }

  return {
    id: `em_${Date.now()}_${Math.floor(Math.random() * 900 + 100)}`,
    userEmail: userEmail || "anonymous",
    filename: filename || "uploaded_email.eml",
    analyzedAt: new Date().toISOString(),
    verdict,
    riskScore,
    confidence,
    headers: {
      fromRaw,
      fromDisplayName: fromParsed.displayName,
      fromAddress: fromParsed.email,
      fromDomain: fromParsed.domain,
      replyToRaw,
      replyToAddress: replyToParsed.email,
      replyToDomain: replyToParsed.domain,
      returnPathRaw,
      returnPathDomain: returnPathParsed.domain,
      toRaw,
      subject,
      date,
      messageId,
      relayCount,
    },
    authChecks: {
      spf: spfCheck,
      dkim: dkimCheck,
      dmarc: dmarcCheck,
    },
    spoofingFlags,
    links,
    attachments,
    urgencySignals,
    summary,
    recommendations,
    rawHeadersPreview: rawHeaderBlock,
  };
}
