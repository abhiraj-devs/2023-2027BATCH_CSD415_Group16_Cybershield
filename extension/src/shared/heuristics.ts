import type { HeuristicResult } from "./types";
import { safeParseUrl, isPunycodeHost } from "./urlUtils";

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "shorturl.at",
  "rb.gy",
  "cutt.ly",
]);

const SUSPICIOUS_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "verification",
  "account",
  "update",
  "secure",
  "password",
  "credential",
  "wallet",
  "bank",
  "payment",
  "confirm",
  "security",
  "suspended",
  "paypal",
  "microsoft",
  "office365",
  "apple",
  "netflix",
];

const RISKY_TLDS = [
  ".tk",
  ".cf",
  ".ga",
  ".ml",
  ".gq",
  ".xyz",
  ".top",
  ".icu",
  ".win",
  ".pw",
  ".vip",
  ".click",
];

export function calculateShannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function runFastHeuristics(rawUrl: string): HeuristicResult {
  const parsed = safeParseUrl(rawUrl);
  if (!parsed) {
    return {
      score: 0,
      suspicious: false,
      entropy: 0,
      isIpHost: false,
      isPunycode: false,
      subdomainCount: 0,
      indicators: [],
    };
  }

  const host = parsed.hostname.toLowerCase();
  const lowerUrl = rawUrl.toLowerCase();
  const indicators: string[] = [];
  let score = 0;

  const isIpHost = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  const isPunycode = isPunycodeHost(host);
  const subdomainCount = Math.max(0, host.split(".").length - 2);
  const entropy = calculateShannonEntropy(host + parsed.pathname);
  const hasAt = rawUrl.includes("@");
  const hyphenCount = (host.match(/-/g) || []).length;

  if (parsed.protocol !== "https:") {
    score += 18;
    indicators.push("Unencrypted HTTP protocol");
  }
  if (isIpHost) {
    score += 36;
    indicators.push("Raw IPv4 host instead of registered domain");
  }
  if (hasAt) {
    score += 35;
    indicators.push("Contains @ authority confusion character");
  }
  if (isPunycode) {
    score += 34;
    indicators.push("Punycode/IDN homoglyph domain (xn--)");
  }
  if (subdomainCount > 3) {
    score += 22;
    indicators.push(`Excessive subdomains (${subdomainCount})`);
  }
  if (entropy > 4.2) {
    score += 18;
    indicators.push(`High lexical entropy (${entropy})`);
  }
  if (hyphenCount >= 3) {
    score += 14;
    indicators.push(`Multiple hyphens in domain (${hyphenCount})`);
  }
  if (URL_SHORTENERS.has(host)) {
    score += 24;
    indicators.push(`Known URL shortener (${host})`);
  }
  if (RISKY_TLDS.some((tld) => host.endsWith(tld))) {
    score += 20;
    indicators.push("High-risk top-level domain");
  }

  const hits = SUSPICIOUS_KEYWORDS.filter((kw) => lowerUrl.includes(kw));
  if (hits.length > 0) {
    score += Math.min(40, hits.length * 14);
    indicators.push(`Credential/brand keyword(s): ${hits.slice(0, 3).join(", ")}`);
  }

  const finalScore = Math.min(100, score);
  return {
    score: finalScore,
    suspicious: finalScore >= 32 || isIpHost || hasAt || isPunycode || URL_SHORTENERS.has(host),
    entropy,
    isIpHost,
    isPunycode,
    subdomainCount,
    indicators,
  };
}
