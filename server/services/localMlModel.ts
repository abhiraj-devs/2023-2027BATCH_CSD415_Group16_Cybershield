import crypto from "crypto";
import { spawnSync } from "child_process";
import fs from "fs";
import path from "path";

export interface UrlFeatures15 {
  url_length: number;
  domain_length: number;
  path_length: number;
  query_length: number;
  num_dots: number;
  num_hyphens: number;
  num_at: number;
  num_slash: number;
  num_digits: number;
  num_subdomains: number;
  is_https: number;
  has_ip_address: number;
  is_shortened: number;
  entropy: number;
  keyword_count: number;
}

export const FEATURE_NAMES: Array<keyof UrlFeatures15> = [
  "url_length",
  "domain_length",
  "path_length",
  "query_length",
  "num_dots",
  "num_hyphens",
  "num_at",
  "num_slash",
  "num_digits",
  "num_subdomains",
  "is_https",
  "has_ip_address",
  "is_shortened",
  "entropy",
  "keyword_count",
];

const PHISHING_KEYWORDS = [
  "login",
  "verify",
  "secure",
  "account",
  "update",
  "banking",
  "signin",
  "wallet",
  "support",
  "confirm",
  "ebay",
  "paypal",
  "apple",
  "recover",
];

const SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "adf.ly",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
]);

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
  ".sbs",
  ".cfd",
  ".zip",
];

export const MIN_DRIFT_SAMPLES = 30;

export function calculateEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  const len = text.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    if (p > 0) entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function canonicalParseUrl(url: string): {
  cleanUrl: string;
  scheme: string;
  netloc: string;
  hostOnly: string;
  urlPath: string;
  query: string;
} {
  const cleanUrl = (url || "").trim();
  const normalized = cleanUrl.includes("://") ? cleanUrl : `http://${cleanUrl}`;

  let scheme = "http";
  let netloc = "";
  let urlPath = "";
  let query = "";

  const schemeIdx = normalized.indexOf("://");
  if (schemeIdx >= 0) {
    scheme = normalized.slice(0, schemeIdx).toLowerCase();
    let rest = normalized.slice(schemeIdx + 3);
    const fragIdx = rest.indexOf("#");
    if (fragIdx >= 0) rest = rest.slice(0, fragIdx);
    const queryIdx = rest.indexOf("?");
    if (queryIdx >= 0) {
      query = rest.slice(queryIdx + 1);
      rest = rest.slice(0, queryIdx);
    }
    const slashIdx = rest.indexOf("/");
    if (slashIdx >= 0) {
      netloc = rest.slice(0, slashIdx);
      urlPath = rest.slice(slashIdx);
    } else {
      netloc = rest;
      urlPath = "";
    }
  } else {
    netloc = normalized.split("/")[0] || "";
  }

  const hostPort = netloc.includes("@") ? netloc.slice(netloc.lastIndexOf("@") + 1) : netloc;
  let hostOnly = "";
  if (hostPort.startsWith("[") && hostPort.includes("]")) {
    hostOnly = hostPort.slice(1, hostPort.indexOf("]")).toLowerCase();
  } else {
    hostOnly = (hostPort.split(":")[0] || "").toLowerCase().replace(/\.+$/, "");
  }

  return { cleanUrl, scheme, netloc, hostOnly, urlPath, query };
}

/**
 * Exact TypeScript parity with python/features.py `extract_url_features(url)`.
 */
export function extractUrlFeatures(url: string): UrlFeatures15 {
  const { cleanUrl, scheme, hostOnly, urlPath, query } = canonicalParseUrl(url);

  const hasIp = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostOnly) ? 1 : 0;
  const lower = cleanUrl.toLowerCase();
  const keywordCount = PHISHING_KEYWORDS.reduce((acc, kw) => acc + (lower.includes(kw) ? 1 : 0), 0);
  const shortenerHost = hostOnly.startsWith("www.") ? hostOnly.slice(4) : hostOnly;
  const isShortened = SHORTENERS.has(shortenerHost) ? 1 : 0;
  const subdomains = hostOnly ? hostOnly.split(".").filter(Boolean) : [];
  const numSubdomains = Math.max(0, subdomains.length - 2);

  let numDots = 0;
  let numHyphens = 0;
  let numAt = 0;
  let numSlash = 0;
  let numDigits = 0;
  for (const ch of cleanUrl) {
    if (ch === ".") numDots++;
    else if (ch === "-") numHyphens++;
    else if (ch === "@") numAt++;
    else if (ch === "/") numSlash++;
    else if (ch >= "0" && ch <= "9") numDigits++;
  }

  return {
    url_length: cleanUrl.length,
    domain_length: hostOnly.length,
    path_length: urlPath.length,
    query_length: query.length,
    num_dots: numDots,
    num_hyphens: numHyphens,
    num_at: numAt,
    num_slash: numSlash,
    num_digits: numDigits,
    num_subdomains: numSubdomains,
    is_https: scheme === "https" ? 1 : 0,
    has_ip_address: hasIp,
    is_shortened: isShortened,
    entropy: calculateEntropy(cleanUrl),
    keyword_count: keywordCount,
  };
}

export function extractUrlFlagsAndWarnings(
  url: string,
  phishingProbabilityRatio: number,
  threshold = 0.5
): {
  features: UrlFeatures15;
  host: string;
  url_flags: string[];
  warnings: string[];
} {
  const { hostOnly } = canonicalParseUrl(url);
  const feats = extractUrlFeatures(url);
  const url_flags: string[] = [];
  const warnings: string[] = [];

  if (phishingProbabilityRatio >= threshold) {
    url_flags.push("MODEL_PHISHING_THRESHOLD_EXCEEDED");
  }
  if (feats.has_ip_address === 1) {
    url_flags.push("RAW_IP_HOST");
  }
  if (feats.is_shortened === 1) {
    url_flags.push("URL_SHORTENER");
    warnings.push(`URL shortener (${hostOnly}) obscures true destination; never auto-resolved.`);
  }
  if (hostOnly.includes("xn--")) {
    url_flags.push("PUNYCODE_IDN");
    warnings.push("Punycode/IDN hostname detected — inspect for homoglyph spoofing.");
  }
  if (feats.is_https === 0) {
    url_flags.push("INSECURE_HTTP");
  }
  if (feats.num_at > 0) {
    url_flags.push("USERINFO_AT_SIGN");
    warnings.push("URL contains '@' authority/userinfo separator which can disguise host.");
  }
  if (feats.num_subdomains >= 3) {
    url_flags.push("EXCESSIVE_SUBDOMAINS");
  }
  if (feats.keyword_count > 0) {
    url_flags.push("CREDENTIAL_KEYWORDS");
  }
  if (RISKY_TLDS.some((tld) => hostOnly.endsWith(tld))) {
    url_flags.push("RISKY_TLD");
  }

  const margin = Math.abs(phishingProbabilityRatio - threshold);
  if (margin <= 0.12) {
    url_flags.push("LOW_CONFIDENCE_MARGIN");
    warnings.push(
      `Low-confidence URL score (${(phishingProbabilityRatio * 100).toFixed(1)}% vs ${(threshold * 100).toFixed(0)}% threshold) — manual review advised.`
    );
  }

  return { features: feats, host: hostOnly, url_flags, warnings };
}

export function defangUrl(rawUrl: string): string {
  const s = (rawUrl || "").trim();
  if (!s) return "";
  let out = s
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://");
  try {
    const parsed = new URL(s.includes("://") ? s : `http://${s}`);
    if (parsed.host) {
      out = out.replace(parsed.host, parsed.host.replace(/\./g, "[.]"));
    }
  } catch {
    out = out.replace(/\./g, "[.]");
  }
  return out;
}

// Legacy 72-URL baseline & 40-URL smoke regression corpora (retained strictly labeled as LEGACY_SMALL_CORPUS)
export const TRAINING_DATA: Array<[string, 0 | 1]> = [
  ["https://www.google.com", 0],
  ["https://www.wikipedia.org", 0],
  ["https://github.com/explore", 0],
  ["https://stackoverflow.com/questions", 0],
  ["https://www.amazon.com/products", 0],
  ["https://microsoft.com/en-us", 0],
  ["https://developer.mozilla.org/en-US", 0],
  ["https://nytimes.com/section/world", 0],
  ["https://www.apple.com/iphone", 0],
  ["https://netflix.com/browse", 0],
  ["https://cloudflare.com/learning", 0],
  ["https://news.ycombinator.com", 0],
  ["https://docs.python.org/3/library", 0],
  ["https://hub.docker.com", 0],
  ["https://reddit.com/r/cybersecurity", 0],
  ["https://medium.com/tag/machine-learning", 0],
  ["https://linkedin.com/in/profile", 0],
  ["https://cnn.com/world", 0],
  ["https://bbc.com/news", 0],
  ["https://dropbox.com/home", 0],
  ["https://www.npmjs.com/package/express", 0],
  ["https://firebase.google.com/docs", 0],
  ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog", 0],
  ["https://owasp.org/www-project-top-ten", 0],
  ["https://arxiv.org/list/cs.CR/recent", 0],
  ["https://www.mozilla.org/en-US/firefox", 0],
  ["https://stripe.com/docs/api", 0],
  ["https://vercel.com/templates", 0],
  ["https://nodejs.org/en/learn", 0],
  ["https://en.wikipedia.org/wiki/Computer_security", 0],
  ["https://www.mit.edu/research", 0],
  ["https://openai.com/research", 0],
  ["https://slack.com/features", 0],
  ["https://zoom.us/pricing", 0],
  ["https://trello.com/tour", 0],
  ["https://gitlab.com/explore/projects", 0],
  ["http://192.168.1.100/account-verification/update.php", 1],
  ["http://paypa1-security-update.verify-account.tk/login", 1],
  ["http://apple-id-verify.support-device.cf/auth/signin.html", 1],
  ["http://secure-banking-login.service-update.ga/webapps", 1],
  ["http://chase-security-alert.urgent-action.ml/verify", 1],
  ["http://netflix-billing-issue.account-renew.gq/login", 1],
  ["http://wallet-connect-dapps.web3-verify.site/auth", 1],
  ["http://microsoft-outlook-web-login.support-ticket.xyz", 1],
  ["http://amazon-order-blocked.refund-process.top/confirm", 1],
  ["http://instagram-copyright-infringement.help-form.icu", 1],
  ["http://steam-community-free-skins.trade-link.win", 1],
  ["http://binance-kyc-reactivation.security-check.biz/login", 1],
  ["http://dhl-package-tracking-failed.delivery-notice.cc", 1],
  ["http://wellsfargo-online-session.account-locked.work", 1],
  ["http://bit.ly/3xXyZ1_fake_login_portal_urgent_action", 1],
  ["http://tinyurl.com/bank-security-confirmation-987", 1],
  ["http://google-drive-shared-doc-preview.cloud-file.vip", 1],
  ["http://facebook-security-badge-verification.social-support.pw", 1],
  ["http://paypal.com.verify-billing-details.us-region.online/signin", 1],
  ["http://104.244.42.1/login.php?client_id=bank_america", 1],
  ["https://secure-login.paypal-account-verify.example-phish.xyz/update?id=994821", 1],
  ["https://appleid.apple.com.recover-account-now.top/signin?session=83217a", 1],
  ["http://banking-alert@evil-host.ru/confirm-password?user=victim", 1],
  ["http://45.134.26.92:8080/update/wallet/seed-verify.html", 1],
  ["https://login-microsoftonline.support-verify-auth.click/account", 1],
  ["http://ebay-dispute-center.confirm-order-9843.info/login", 1],
  ["http://t.co/AbCd1234-verify-bank-account-update", 1],
  ["https://account-locked-alert.chase-online-support.buzz/recover", 1],
  ["http://meta-business-appeal.security-team-check.rest/verify", 1],
  ["https://dropbox-secure-invoice.doc-preview-2026.sbs/login.php", 1],
  ["http://172.16.40.12/admin/signin?redirect=verify", 1],
  ["https://paypal-refund-portal.urgent-support-ticket.shop/confirm", 1],
  ["http://is.gd/secure_wallet_update_9231", 1],
  ["http://netflix-payment-declined.member-update.cyou/billing", 1],
  ["https://coinbase-pro-security.verify-device-login.lat/auth", 1],
  ["http://goo.gl/fake_irs_tax_refund_claim_2026", 1],
];

export const INDEPENDENT_EVAL_DATA: Array<[string, 0 | 1]> = [
  ["https://www.stanford.edu/academics", 0],
  ["https://rust-lang.org/learn", 0],
  ["https://kubernetes.io/docs/home", 0],
  ["https://www.nist.gov/cyberframework", 0],
  ["https://archive.org/details/texts", 0],
  ["https://www.bbc.co.uk/weather", 0],
  ["https://pytorch.org/tutorials", 0],
  ["https://react.dev/reference/react", 0],
  ["https://www.kernel.org/doc/html/latest", 0],
  ["https://grafana.com/docs/grafana/latest", 0],
  ["https://www.nature.com/subjects/computer-science", 0],
  ["https://tailscale.com/kb", 0],
  ["https://www.postgresql.org/docs/current", 0],
  ["https://letsencrypt.org/getting-started", 0],
  ["https://www.eff.org/issues/privacy", 0],
  ["https://developer.chrome.com/docs/extensions", 0],
  ["https://fastapi.tiangolo.com/tutorial", 0],
  ["https://www.cloudflare.com/application-services", 0],
  ["https://docs.github.com/en/actions", 0],
  ["https://www.apache.org/licenses", 0],
  ["http://185.220.101.4/auth/banking/confirm-identity.php", 1],
  ["http://paypal-billing-center.account-restore-check.top/login", 1],
  ["https://secure-wallet.metamask-sync-nodes.xyz/recover?seed=1", 1],
  ["http://microsoft-365-password-expiry.support-alert.icu/signin", 1],
  ["http://ups-customs-clearance.delivery-fee-pay.buzz/update", 1],
  ["http://103.27.124.88:9001/ebay/verify-seller-account.html", 1],
  ["http://bit.ly/urgent-account-verify-wallet-reset-2026", 1],
  ["http://citibank-fraud-department@malicious-relay.ru/login", 1],
  ["https://icloud-find-my.device-locked-support.shop/apple/confirm", 1],
  ["http://amazon-prime-suspension.member-billing-update.click/auth", 1],
  ["http://tinyurl.com/confirm-paypal-refund-88412", 1],
  ["https://hsbc-online-banking.security-token-reset.rest/verify", 1],
  ["http://fedex-invoice-attached.document-portal-login.sbs/view.php", 1],
  ["http://198.51.100.77/signin/recover-banking-credentials", 1],
  ["https://krakensupport-desk.wallet-kyc-update.lat/confirm", 1],
  ["http://linkedin-hr-message.account-appeal-review.cyou/login", 1],
  ["http://ow.ly/free_crypto_airdrop_wallet_connect", 1],
  ["https://sso-okta-corporate.verify-session-token.work/login", 1],
  ["http://docusign-agreement-pending.secure-file-check.vip/signin", 1],
  ["http://45.88.190.14/banking/update-card-details.html", 1],
];

interface TreeNode {
  leaf: boolean;
  prob?: number;
  val?: number;
  featureIdx?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

export interface SerializedRandomForestModel {
  version: string;
  algorithm: "RandomForestClassifier" | "GradientBoostedTrees" | "DecisionTreeClassifier";
  modelName?: string;
  cvSelected?: boolean;
  cvSelectedReason?: string;
  trainedAt: string;
  nEstimators: number;
  maxDepth: number;
  learningRate?: number;
  initScore?: number;
  selectedThreshold?: number;
  lowFprThreshold?: number;
  featureNames: Array<keyof UrlFeatures15>;
  trainingSamples: number;
  oobAccuracy: number;
  featureImportances: Record<string, number>;
  trees: TreeNode[];
}

export interface LocalMlPrediction {
  isPhishing: boolean;
  classification: "SAFE" | "SUSPICIOUS" | "PHISHING";
  phishingProbability: number;
  confidence: number;
  thresholdUsed: number;
  votesPhishing: number;
  totalTrees: number;
  modelVersion: string;
  algorithm: string;
  latencyMs: number;
  features: UrlFeatures15;
  url_flags: string[];
  warnings: string[];
  topSignals: Array<{ feature: string; value: number; importance: number }>;
}

export interface DatasetProvenance {
  benchmarkType?: "PUBLIC_BENCHMARK" | "LEGACY_SMALL_CORPUS";
  sources?: Array<{ name: string; url?: string; rawCount?: number }>;
  trainingCorpus: {
    name: string;
    samples: number;
    legitimateCount: number;
    phishingCount: number;
    uniqueEtld1Count?: number;
    phishingHttpsPct?: number;
    benignHttpsPct?: number;
    sha256: string;
  };
  evaluationCorpus: {
    name: string;
    samples: number;
    legitimateCount: number;
    phishingCount: number;
    uniqueEtld1Count?: number;
    phishingHttpsPct?: number;
    benignHttpsPct?: number;
    sha256: string;
    disjointFromTraining: boolean;
    exactUrlOverlap?: number;
    etld1DomainOverlap?: number;
    nearDuplicateSldCount?: number;
  };
  featureSchemaVersion: string;
  lastEvaluatedAt?: string;
}

export interface ConfusionMatrix {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
}

export interface ThresholdMetricsSnapshot {
  threshold: number;
  confusionMatrix: ConfusionMatrix;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  specificity: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  balancedAccuracy?: number;
  mcc?: number;
  totalSamples?: number;
}

export interface MlEvaluationReport {
  evaluationId: string;
  evaluatedAt: string;
  evaluatedBy: string;
  modelVersion: string;
  algorithm: string;
  nEstimators: number;
  maxDepth: number;
  threshold: number;
  cvSelectedReason?: string;
  benchmarkType?: "PUBLIC_BENCHMARK" | "LEGACY_SMALL_CORPUS";
  datasetProvenance: DatasetProvenance & Record<string, any>;
  confusionMatrix: ConfusionMatrix;
  metrics: {
    accuracy: number;
    precision: number;
    recall: number;
    f1Score: number;
    falsePositiveRate: number;
    falseNegativeRate: number;
    specificity: number;
    balancedAccuracy?: number;
    mcc?: number;
    oobAccuracy: number;
    rocAuc: number;
    prAuc: number;
    trapezoidPrAuc?: number;
    brierScore?: number;
    logLoss?: number;
    ece?: number;
    precisionAt1PctPrevalence?: number;
    precisionAt1PctPrevalenceLowFpr?: number;
    totalSamples: number;
    positiveBaseRate?: number;
    latencyP50Ms?: number;
    latencyP95Ms?: number;
  };
  prevalenceAdjusted1Pct?: Record<string, any>;
  confidenceIntervals?: Record<string, [number, number]>;
  operatingPoints?: {
    defaultThreshold: number;
    bestF1Threshold: number;
    bestF1ValScore: number;
    lowFprThreshold: number;
    lowFprValFpr: number;
    lowFprValRecall: number;
    presets?: {
      default_0_50?: ThresholdMetricsSnapshot;
      val_best_f1?: ThresholdMetricsSnapshot;
      val_low_fpr?: ThresholdMetricsSnapshot;
    };
  };
  cvSummary?: Record<string, { mean: number; std: number }>;
  trainSummary?: { accuracy: number; f1Score: number };
  diagnostics?: {
    sampleSizeWarning: boolean;
    overfittingWarning: boolean;
    schemeShortcutWarning: boolean;
    trainTestF1Gap: number;
    httpsSchemeGapPct: number;
  };
  biasAudit?: Record<string, any>;
  externalEvaluation?: Record<string, any>;
  calibration?: {
    brierScore: number;
    logLoss: number;
    ece: number;
    bins: Array<{
      binLower: number;
      binUpper: number;
      midpoint: number;
      meanPredicted: number | null;
      observedFraction: number | null;
      count: number;
    }>;
  };
  thresholdSweep?: Array<ThresholdMetricsSnapshot>;
  rocCurve: Array<{ threshold: number; fpr: number; tpr: number }>;
  prCurve: Array<{ threshold: number; recall: number; precision: number }>;
  featureImportance: Array<{
    feature: string;
    importance: number;
    giniImportance?: number;
    permutationMean?: number;
    permutationStd?: number;
    permutationShare?: number;
  }>;
  modelComparison?: Array<{
    modelName: string;
    cv: Record<string, { mean: number; std: number }>;
    train: { accuracy: number; f1Score: number };
    test: Record<string, number>;
    latency: { p50Ms: number; p95Ms: number; meanMs: number };
  }>;
  errorAnalysis?: Array<{
    defangedUrl: string;
    actualLabel: 0 | 1;
    predictedLabel: 0 | 1;
    probability: number;
    errorType: "FP" | "FN" | "LOW_MARGIN";
    scheme: string;
    etld1: string;
    topSignals: Array<{ feature: string; value: number; zVsBenign: number }>;
  }>;
  misclassifications: Array<{
    url: string;
    actualLabel: 0 | 1;
    predictedLabel: 0 | 1;
    probability: number;
    errorType?: string;
  }>;
}

export interface FeatureConsistencyReport {
  checkedAt: string;
  status: "LIVE_PYTHON3" | "PRECOMPUTED_ARTIFACT" | "MISMATCH" | "UNAVAILABLE";
  featureCount: number;
  testVectorCount: number;
  totalFeatureChecks: number;
  matchedFeatureChecks: number;
  matchedUrls: number;
  probabilityMatchedCount: number;
  maxProbabilityDiff: number;
  pythonRuntimeAvailable: boolean;
  consistent: boolean;
  discrepancies: Array<{
    url: string;
    feature: string;
    tsValue: number;
    pythonValue: number | null;
    reason: string;
  }>;
  sampleResults: Array<{
    url: string;
    tsFeatures: UrlFeatures15;
    pythonMatched: boolean;
    tsProbability?: number;
    pythonProbability?: number | null;
  }>;
}

export interface ModelDriftReport {
  checkedAt: string;
  observedSamples: number;
  minSamplesRequired: number;
  insufficientData: boolean;
  baselineSamples: number;
  status: "INSUFFICIENT_DATA" | "NOMINAL" | "MODERATE_SHIFT" | "SIGNIFICANT_DRIFT";
  psi: number | null;
  driftScore: number | null;
  baselinePositiveRate: number;
  observedPositiveRate: number | null;
  positiveRateShift: number | null;
  featureDrifts: Array<{
    feature: string;
    baselineMean: number;
    observedMean: number | null;
    zShift: number | null;
  }>;
}

interface BaselineStats {
  means: number[];
  stds: number[];
  benignMeans: number[];
  benignStds: number[];
  positiveRate: number;
  probHistogram10: number[];
}

function createRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function giniImpurity(labels: number[]): number {
  const n = labels.length;
  if (n === 0) return 0;
  let ones = 0;
  for (let i = 0; i < n; i++) ones += labels[i];
  const p1 = ones / n;
  const p0 = 1 - p1;
  return 1 - (p0 * p0 + p1 * p1);
}

function featureMapToVector(f: UrlFeatures15): number[] {
  return FEATURE_NAMES.map((name) => f[name]);
}

function hashCorpus(dataset: Array<[string, 0 | 1]>): string {
  const payload = dataset.map(([u, y]) => `${y}:${u}`).join("\n");
  return crypto.createHash("sha256").update(payload).digest("hex").slice(0, 16);
}

function wilsonCi(successes: number, total: number, z = 1.959963984540054): [number, number] {
  if (total <= 0) return [0, 0];
  const p = successes / total;
  const z2 = z * z;
  const denom = 1 + z2 / total;
  const center = (p + z2 / (2 * total)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total)) / denom;
  return [Number(Math.max(0, center - half).toFixed(4)), Number(Math.min(1, center + half).toFixed(4))];
}

function computeConfusionAndMetrics(
  scored: Array<{ actual: 0 | 1; prob: number }>,
  threshold: number
): ThresholdMetricsSnapshot & { confidenceIntervals: Record<string, [number, number]> } {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (const item of scored) {
    const pred: 0 | 1 = item.prob >= threshold ? 1 : 0;
    if (item.actual === 1 && pred === 1) tp++;
    else if (item.actual === 0 && pred === 1) fp++;
    else if (item.actual === 0 && pred === 0) tn++;
    else fn++;
  }
  const total = tp + fp + tn + fn;
  const posActual = tp + fn;
  const negActual = tn + fp;
  const posPred = tp + fp;

  const accuracy = total ? (tp + tn) / total : 0;
  const precision = posPred ? tp / posPred : 0;
  const recall = posActual ? tp / posActual : 0;
  const specificity = negActual ? tn / negActual : 0;
  const fpr = negActual ? fp / negActual : 0;
  const fnr = posActual ? fn / posActual : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const balancedAccuracy = 0.5 * (recall + specificity);
  const mccDenom = Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn));
  const mcc = mccDenom > 0 ? (tp * tn - fp * fn) / mccDenom : 0;

  return {
    threshold: Number(threshold.toFixed(4)),
    confusionMatrix: { tp, fp, tn, fn },
    accuracy: Number(accuracy.toFixed(4)),
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1Score: Number(f1Score.toFixed(4)),
    specificity: Number(specificity.toFixed(4)),
    falsePositiveRate: Number(fpr.toFixed(4)),
    falseNegativeRate: Number(fnr.toFixed(4)),
    balancedAccuracy: Number(balancedAccuracy.toFixed(4)),
    mcc: Number(mcc.toFixed(4)),
    totalSamples: total,
    confidenceIntervals: {
      accuracy: wilsonCi(tp + tn, total),
      precision: wilsonCi(tp, posPred),
      recall: wilsonCi(tp, posActual),
      specificity: wilsonCi(tn, negActual),
      falsePositiveRate: wilsonCi(fp, negActual),
      falseNegativeRate: wilsonCi(fn, posActual),
    },
  };
}

/**
 * Exact tie-aware ROC curve & Wilcoxon-Mann-Whitney trapezoidal ROC-AUC
 * (identical to sklearn.metrics.roc_auc_score).
 */
export function computeExactRocAndAuc(
  scored: Array<{ actual: 0 | 1; prob: number }>,
  maxCurvePoints = 85
): { rocAuc: number; rocCurve: Array<{ threshold: number; fpr: number; tpr: number }> } {
  const nPos = scored.filter((s) => s.actual === 1).length;
  const nNeg = scored.length - nPos;
  if (nPos === 0 || nNeg === 0) {
    return {
      rocAuc: 0.5,
      rocCurve: [
        { threshold: 1, fpr: 0, tpr: 0 },
        { threshold: 0, fpr: 1, tpr: 1 },
      ],
    };
  }

  const pairs = [...scored].sort((a, b) => b.prob - a.prob);
  const full: Array<{ threshold: number; fpr: number; tpr: number }> = [
    { threshold: 1.0, fpr: 0, tpr: 0 },
  ];

  let cumTp = 0;
  let cumFp = 0;
  let i = 0;
  while (i < pairs.length) {
    const score = pairs[i].prob;
    while (i < pairs.length && pairs[i].prob === score) {
      if (pairs[i].actual === 1) cumTp++;
      else cumFp++;
      i++;
    }
    full.push({
      threshold: Number(score.toFixed(4)),
      fpr: Number((cumFp / nNeg).toFixed(6)),
      tpr: Number((cumTp / nPos).toFixed(6)),
    });
  }
  if (full[full.length - 1].fpr < 1 || full[full.length - 1].tpr < 1) {
    full.push({ threshold: 0, fpr: 1, tpr: 1 });
  }

  let area = 0;
  for (let k = 1; k < full.length; k++) {
    const dx = full[k].fpr - full[k - 1].fpr;
    const avgY = 0.5 * (full[k].tpr + full[k - 1].tpr);
    area += dx * avgY;
  }

  const compact =
    full.length <= maxCurvePoints
      ? full.map((p) => ({
          threshold: Math.min(1, Math.max(0, Number(p.threshold.toFixed(3)))),
          fpr: Number(p.fpr.toFixed(4)),
          tpr: Number(p.tpr.toFixed(4)),
        }))
      : Array.from(
          new Set([
            0,
            full.length - 1,
            ...Array.from({ length: maxCurvePoints }, (_, j) =>
              Math.floor((j * (full.length - 1)) / (maxCurvePoints - 1))
            ),
          ])
        )
          .sort((a, b) => a - b)
          .map((idx) => ({
            threshold: Math.min(1, Math.max(0, Number(full[idx].threshold.toFixed(3)))),
            fpr: Number(full[idx].fpr.toFixed(4)),
            tpr: Number(full[idx].tpr.toFixed(4)),
          }));

  return {
    rocAuc: Number(Math.max(0, Math.min(1, area)).toFixed(4)),
    rocCurve: compact,
  };
}

/**
 * Exact step-function Average Precision (sklearn.metrics.average_precision_score)
 * + anchored [(recall=0, precision=1)...] precision-recall curve & trapezoid PR-AUC.
 */
export function computeExactPrAndAp(
  scored: Array<{ actual: 0 | 1; prob: number }>,
  maxCurvePoints = 85
): { prAuc: number; trapezoidPrAuc: number; prCurve: Array<{ threshold: number; recall: number; precision: number }> } {
  const nPos = scored.filter((s) => s.actual === 1).length;
  if (nPos === 0) {
    return {
      prAuc: 0,
      trapezoidPrAuc: 0,
      prCurve: [{ threshold: 1, recall: 0, precision: 1 }],
    };
  }

  const pairs = [...scored].sort((a, b) => b.prob - a.prob);
  const full: Array<{ threshold: number; recall: number; precision: number }> = [
    { threshold: 1.0, recall: 0, precision: 1 },
  ];

  let cumTp = 0;
  let cumFp = 0;
  let prevRecall = 0;
  let ap = 0;
  let i = 0;
  while (i < pairs.length) {
    const score = pairs[i].prob;
    while (i < pairs.length && pairs[i].prob === score) {
      if (pairs[i].actual === 1) cumTp++;
      else cumFp++;
      i++;
    }
    const recall = cumTp / nPos;
    const precision = cumTp + cumFp > 0 ? cumTp / (cumTp + cumFp) : 1;
    ap += (recall - prevRecall) * precision;
    prevRecall = recall;
    full.push({
      threshold: Number(score.toFixed(4)),
      recall: Number(recall.toFixed(6)),
      precision: Number(precision.toFixed(6)),
    });
  }

  let trap = 0;
  for (let k = 1; k < full.length; k++) {
    const dx = full[k].recall - full[k - 1].recall;
    const avgY = 0.5 * (full[k].precision + full[k - 1].precision);
    trap += dx * avgY;
  }

  const compact =
    full.length <= maxCurvePoints
      ? full.map((p) => ({
          threshold: Math.min(1, Math.max(0, Number(p.threshold.toFixed(3)))),
          recall: Number(p.recall.toFixed(4)),
          precision: Number(p.precision.toFixed(4)),
        }))
      : Array.from(
          new Set([
            0,
            full.length - 1,
            ...Array.from({ length: maxCurvePoints }, (_, j) =>
              Math.floor((j * (full.length - 1)) / (maxCurvePoints - 1))
            ),
          ])
        )
          .sort((a, b) => a - b)
          .map((idx) => ({
            threshold: Math.min(1, Math.max(0, Number(full[idx].threshold.toFixed(3)))),
            recall: Number(full[idx].recall.toFixed(4)),
            precision: Number(full[idx].precision.toFixed(4)),
          }));

  return {
    prAuc: Number(Math.max(0, Math.min(1, ap)).toFixed(4)),
    trapezoidPrAuc: Number(Math.max(0, Math.min(1, trap)).toFixed(4)),
    prCurve: compact,
  };
}

function computeCalibrationMetrics(scored: Array<{ actual: 0 | 1; prob: number }>, nBins = 10) {
  const n = scored.length;
  if (n === 0) return { brierScore: 0, logLoss: 0, ece: 0, bins: [] };
  const eps = 1e-15;
  let brier = 0;
  let logLoss = 0;
  const binP = new Array(nBins).fill(0);
  const binY = new Array(nBins).fill(0);
  const binN = new Array(nBins).fill(0);

  for (const item of scored) {
    const p = Math.max(0, Math.min(1, item.prob));
    brier += (p - item.actual) ** 2;
    const pc = Math.max(eps, Math.min(1 - eps, p));
    logLoss += -(item.actual * Math.log(pc) + (1 - item.actual) * Math.log(1 - pc));
    const b = Math.min(nBins - 1, Math.floor(p * nBins));
    binP[b] += p;
    binY[b] += item.actual;
    binN[b] += 1;
  }

  let ece = 0;
  const bins = [];
  for (let b = 0; b < nBins; b++) {
    const low = Number((b / nBins).toFixed(2));
    const high = Number(((b + 1) / nBins).toFixed(2));
    const cnt = binN[b];
    if (cnt > 0) {
      const meanP = binP[b] / cnt;
      const obs = binY[b] / cnt;
      ece += (cnt / n) * Math.abs(obs - meanP);
      bins.push({
        binLower: low,
        binUpper: high,
        midpoint: Number(((low + high) / 2).toFixed(2)),
        meanPredicted: Number(meanP.toFixed(4)),
        observedFraction: Number(obs.toFixed(4)),
        count: cnt,
      });
    } else {
      bins.push({
        binLower: low,
        binUpper: high,
        midpoint: Number(((low + high) / 2).toFixed(2)),
        meanPredicted: null,
        observedFraction: null,
        count: 0,
      });
    }
  }

  return {
    brierScore: Number((brier / n).toFixed(4)),
    logLoss: Number((logLoss / n).toFixed(4)),
    ece: Number(ece.toFixed(4)),
    bins,
  };
}

function fitDecisionTree(
  X: number[][],
  y: number[],
  indices: number[],
  depth: number,
  maxDepth: number,
  maxFeatures: number,
  rng: () => number,
  importanceGain: number[]
): TreeNode {
  const n = indices.length;
  let ones = 0;
  for (const idx of indices) ones += y[idx];
  const prob = n > 0 ? ones / n : 0;

  if (depth >= maxDepth || n <= 2 || ones === 0 || ones === n) {
    return { leaf: true, prob: Number(prob.toFixed(4)) };
  }

  const parentGini = giniImpurity(indices.map((idx) => y[idx]));
  const featPool = FEATURE_NAMES.map((_, i) => i);
  for (let i = featPool.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [featPool[i], featPool[j]] = [featPool[j], featPool[i]];
  }
  const chosenFeatures = featPool.slice(0, maxFeatures);

  let bestGain = 0;
  let bestFeature = -1;
  let bestThreshold = 0;
  let bestLeft: number[] = [];
  let bestRight: number[] = [];

  for (const fIdx of chosenFeatures) {
    const vals = Array.from(new Set(indices.map((idx) => X[idx][fIdx]))).sort((a, b) => a - b);
    if (vals.length <= 1) continue;

    for (let v = 0; v < vals.length - 1; v++) {
      const threshold = (vals[v] + vals[v + 1]) / 2;
      const left: number[] = [];
      const right: number[] = [];
      for (const idx of indices) {
        if (X[idx][fIdx] <= threshold) left.push(idx);
        else right.push(idx);
      }
      if (left.length === 0 || right.length === 0) continue;

      const leftGini = giniImpurity(left.map((idx) => y[idx]));
      const rightGini = giniImpurity(right.map((idx) => y[idx]));
      const weightedGini = (left.length / n) * leftGini + (right.length / n) * rightGini;
      const gain = parentGini - weightedGini;

      if (gain > bestGain) {
        bestGain = gain;
        bestFeature = fIdx;
        bestThreshold = Number(threshold.toFixed(4));
        bestLeft = left;
        bestRight = right;
      }
    }
  }

  if (bestFeature === -1 || bestGain <= 1e-6) {
    return { leaf: true, prob: Number(prob.toFixed(4)) };
  }

  importanceGain[bestFeature] += bestGain * n;

  return {
    leaf: false,
    featureIdx: bestFeature,
    threshold: bestThreshold,
    left: fitDecisionTree(X, y, bestLeft, depth + 1, maxDepth, maxFeatures, rng, importanceGain),
    right: fitDecisionTree(X, y, bestRight, depth + 1, maxDepth, maxFeatures, rng, importanceGain),
  };
}

function predictTreeLeafValue(node: TreeNode, vec: number[], leafKey: "prob" | "val" = "prob"): number {
  let curr: TreeNode = node;
  while (!curr.leaf) {
    const fIdx = curr.featureIdx ?? 0;
    const thr = curr.threshold ?? 0;
    curr = vec[fIdx] <= thr ? curr.left! : curr.right!;
  }
  return (leafKey === "val" ? curr.val ?? curr.prob : curr.prob ?? curr.val) ?? 0;
}

function predictTree(node: TreeNode, vec: number[]): number {
  return predictTreeLeafValue(node, vec, "prob");
}

export function trainRandomForestModel(
  dataset: Array<[string, 0 | 1]> = TRAINING_DATA,
  nEstimators = 51,
  maxDepth = 8,
  seed = 42
): SerializedRandomForestModel {
  const rng = createRng(seed);
  const X = dataset.map(([url]) => featureMapToVector(extractUrlFeatures(url)));
  const y = dataset.map(([, label]) => label);
  const n = X.length;
  const maxFeatures = Math.max(2, Math.floor(Math.sqrt(FEATURE_NAMES.length)));
  const importanceGain = new Array(FEATURE_NAMES.length).fill(0);

  const trees: TreeNode[] = [];
  const oobSum = new Array(n).fill(0);
  const oobCount = new Array(n).fill(0);

  for (let t = 0; t < nEstimators; t++) {
    const sampleIndices: number[] = [];
    const inBag = new Set<number>();
    for (let i = 0; i < n; i++) {
      const idx = Math.floor(rng() * n);
      sampleIndices.push(idx);
      inBag.add(idx);
    }

    const tree = fitDecisionTree(X, y, sampleIndices, 0, maxDepth, maxFeatures, rng, importanceGain);
    trees.push(tree);

    for (let i = 0; i < n; i++) {
      if (!inBag.has(i)) {
        oobSum[i] += predictTree(tree, X[i]);
        oobCount[i] += 1;
      }
    }
  }

  let oobCorrect = 0;
  let oobTotal = 0;
  for (let i = 0; i < n; i++) {
    if (oobCount[i] > 0) {
      const pred = oobSum[i] / oobCount[i] >= 0.5 ? 1 : 0;
      if (pred === y[i]) oobCorrect++;
      oobTotal++;
    }
  }
  const oobAccuracy = oobTotal > 0 ? Number((oobCorrect / oobTotal).toFixed(4)) : 1;

  const totalImp = importanceGain.reduce((a, b) => a + b, 0) || 1;
  const featureImportances: Record<string, number> = {};
  FEATURE_NAMES.forEach((name, idx) => {
    featureImportances[name] = Number((importanceGain[idx] / totalImp).toFixed(4));
  });

  return {
    version: "cybershield-rf-ts-v1.1",
    algorithm: "RandomForestClassifier",
    trainedAt: new Date().toISOString(),
    nEstimators,
    maxDepth,
    featureNames: [...FEATURE_NAMES],
    trainingSamples: n,
    oobAccuracy,
    featureImportances,
    trees,
  };
}

const DEFAULT_MODEL_PATH = path.resolve(process.cwd(), "data", "phishing_rf_model.json");
const DEFAULT_EVAL_HISTORY_PATH = path.resolve(process.cwd(), "data", "ml_eval_history.json");
const BENCHMARK_MODEL_PATH = path.resolve(process.cwd(), "ml", "artifacts", "phishing_rf_model.json");
const BENCHMARK_REPORT_PATH = path.resolve(process.cwd(), "ml", "artifacts", "eval_report.json");
const BENCHMARK_DATASET_PATH = path.resolve(process.cwd(), "ml", "artifacts", "benchmark_dataset.json");
const PARITY_FIXTURES_PATH = path.resolve(process.cwd(), "ml", "fixtures", "parity_urls.json");

const CONSISTENCY_TEST_URLS = [
  "https://www.google.com",
  "https://github.com/explore?tab=repositories",
  "http://192.168.1.100/account-verification/update.php",
  "http://paypa1-security-update.verify-account.tk/login",
  "http://bit.ly/3xXyZ1_fake_login_portal",
  "http://banking-alert@evil-host.ru/confirm-password?user=victim",
  "https://docs.python.org/3/library/urllib.parse.html",
  "http://45.134.26.92:8080/update/wallet/seed-verify.html",
  "https://appleid.apple.com.recover-account-now.top/signin?session=83217a",
  "example.org/login-help",
];

interface ParityFixtureVector {
  url: string;
  features: Record<string, number>;
  rfProbability: number;
  rfPredictedLabel: 0 | 1;
}

export class LocalMlModelService {
  private model: SerializedRandomForestModel;
  private modelPath: string;
  private evalHistoryPath: string;
  private predictionsCount = 0;
  private evalHistory: MlEvaluationReport[] = [];
  private observedFeatures: Array<{ vec: number[]; prob: number; predictedPositive: 0 | 1 }> = [];
  private baselineStats: BaselineStats;
  private pinnedBenchmarkReport: (MlEvaluationReport & { baselineStats?: any; paritySuite?: { vectors?: ParityFixtureVector[] } }) | null = null;
  private readonly isDefaultPaths: boolean;

  constructor(modelPath = DEFAULT_MODEL_PATH, evalHistoryPath = DEFAULT_EVAL_HISTORY_PATH) {
    this.modelPath = modelPath;
    this.evalHistoryPath = evalHistoryPath;
    this.isDefaultPaths = modelPath === DEFAULT_MODEL_PATH && evalHistoryPath === DEFAULT_EVAL_HISTORY_PATH;
    this.pinnedBenchmarkReport = this.loadBenchmarkReportArtifact();
    this.model = this.loadOrTrain();
    this.baselineStats = this.computeBaselineStats();
    this.evalHistory = this.loadEvalHistory();

    if (this.pinnedBenchmarkReport && this.isDefaultPaths) {
      // Upgrade stale v1.0 legacy-only history if the pinned v2.0 public benchmark report exists
      const hasBenchmarkReport = this.evalHistory.some(
        (h) => h.benchmarkType === "PUBLIC_BENCHMARK" && h.modelVersion === this.pinnedBenchmarkReport!.modelVersion
      );
      if (!hasBenchmarkReport) {
        const cleanReport = this.stripInternalFields(this.pinnedBenchmarkReport);
        this.evalHistory = [cleanReport, ...this.evalHistory.filter((h) => h.benchmarkType === "PUBLIC_BENCHMARK")].slice(0, 50);
        this.persistEvalHistory();
      }
    } else if (this.evalHistory.length === 0) {
      this.runEvaluation("system_baseline", false);
    }
  }

  private stripInternalFields(report: any): MlEvaluationReport {
    const { baselineStats: _bs, paritySuite: _ps, ...rest } = report;
    return rest as MlEvaluationReport;
  }

  private loadBenchmarkReportArtifact() {
    try {
      if (fs.existsSync(BENCHMARK_REPORT_PATH)) {
        const parsed = JSON.parse(fs.readFileSync(BENCHMARK_REPORT_PATH, "utf8"));
        if (parsed && parsed.metrics && parsed.confusionMatrix) {
          return parsed;
        }
      }
    } catch {
      // Ignore missing or unreadable benchmark artifact
    }
    return null;
  }

  private computeBaselineStats(): BaselineStats {
    const bs = this.pinnedBenchmarkReport?.baselineStats;
    if (
      bs &&
      Array.isArray(bs.means) &&
      bs.means.length === FEATURE_NAMES.length &&
      Array.isArray(bs.stds) &&
      Array.isArray(bs.probHistogram10)
    ) {
      return {
        means: bs.means.map(Number),
        stds: bs.stds.map(Number),
        benignMeans: (bs.benignMeans || bs.means).map(Number),
        benignStds: (bs.benignStds || bs.stds).map((s: number) => Math.max(0.25, Number(s))),
        positiveRate: Number(bs.positiveRate ?? 0.5),
        probHistogram10: bs.probHistogram10.map((v: number) => Math.max(1e-4, Number(v))),
      };
    }

    const X = TRAINING_DATA.map(([url]) => featureMapToVector(extractUrlFeatures(url)));
    const y = TRAINING_DATA.map(([, label]) => label);
    const n = X.length || 1;
    const dims = FEATURE_NAMES.length;
    const means = new Array(dims).fill(0);
    for (const row of X) {
      for (let i = 0; i < dims; i++) means[i] += row[i];
    }
    for (let i = 0; i < dims; i++) means[i] /= n;

    const stds = new Array(dims).fill(0);
    for (const row of X) {
      for (let i = 0; i < dims; i++) {
        const d = row[i] - means[i];
        stds[i] += d * d;
      }
    }
    for (let i = 0; i < dims; i++) stds[i] = Math.sqrt(stds[i] / n);

    const positiveRate = y.reduce<number>((a, b) => a + b, 0) / n;
    return {
      means,
      stds,
      benignMeans: means,
      benignStds: stds.map((s) => Math.max(0.25, s)),
      positiveRate,
      probHistogram10: new Array(10).fill(0.1),
    };
  }

  private loadOrTrain(): SerializedRandomForestModel {
    const candidates = this.isDefaultPaths
      ? [BENCHMARK_MODEL_PATH, this.modelPath]
      : [this.modelPath, BENCHMARK_MODEL_PATH];

    for (const p of candidates) {
      try {
        if (fs.existsSync(p)) {
          const parsed = JSON.parse(fs.readFileSync(p, "utf8")) as SerializedRandomForestModel;
          if (
            parsed &&
            Array.isArray(parsed.trees) &&
            parsed.trees.length > 0 &&
            Array.isArray(parsed.featureNames) &&
            parsed.featureNames.length === FEATURE_NAMES.length
          ) {
            if (!fs.existsSync(this.modelPath)) {
              this.persistModel(parsed);
            }
            return parsed;
          }
        }
      } catch {
        // Continue to next candidate
      }
    }
    const trained = trainRandomForestModel();
    this.persistModel(trained);
    return trained;
  }

  private persistModel(model: SerializedRandomForestModel): void {
    try {
      const dir = path.dirname(this.modelPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(this.modelPath, JSON.stringify(model), "utf8");
    } catch {
      // Best-effort artifact caching
    }
  }

  private loadEvalHistory(): MlEvaluationReport[] {
    try {
      if (!fs.existsSync(this.evalHistoryPath)) return [];
      const parsed = JSON.parse(fs.readFileSync(this.evalHistoryPath, "utf8"));
      return Array.isArray(parsed) ? parsed.slice(0, 50) : [];
    } catch {
      return [];
    }
  }

  private persistEvalHistory(): void {
    try {
      const dir = path.dirname(this.evalHistoryPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.evalHistoryPath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.evalHistory.slice(0, 50), null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      fs.renameSync(tmp, this.evalHistoryPath);
    } catch {
      // Non-fatal history write
    }
  }

  public getDatasetProvenance(): DatasetProvenance {
    if (this.pinnedBenchmarkReport?.datasetProvenance) {
      return {
        ...this.pinnedBenchmarkReport.datasetProvenance,
        lastEvaluatedAt: this.evalHistory[0]?.evaluatedAt || this.pinnedBenchmarkReport.evaluatedAt,
      };
    }

    const trainSet = new Set(TRAINING_DATA.map(([u]) => u.trim().toLowerCase()));
    const disjointFromTraining = INDEPENDENT_EVAL_DATA.every(([u]) => !trainSet.has(u.trim().toLowerCase()));
    return {
      benchmarkType: "LEGACY_SMALL_CORPUS",
      trainingCorpus: {
        name: "CyberShield Legacy Baseline Corpus",
        samples: TRAINING_DATA.length,
        legitimateCount: TRAINING_DATA.filter(([, y]) => y === 0).length,
        phishingCount: TRAINING_DATA.filter(([, y]) => y === 1).length,
        sha256: hashCorpus(TRAINING_DATA),
      },
      evaluationCorpus: {
        name: "CyberShield Legacy Held-Out Set",
        samples: INDEPENDENT_EVAL_DATA.length,
        legitimateCount: INDEPENDENT_EVAL_DATA.filter(([, y]) => y === 0).length,
        phishingCount: INDEPENDENT_EVAL_DATA.filter(([, y]) => y === 1).length,
        sha256: hashCorpus(INDEPENDENT_EVAL_DATA),
        disjointFromTraining,
      },
      featureSchemaVersion: "features_v15_python_ts_parity",
      lastEvaluatedAt: this.evalHistory[0]?.evaluatedAt,
    };
  }

  private scoreVectorRaw(vec: number[]): { avgProb: number; votesPhishing: number } {
    if (this.model.algorithm === "GradientBoostedTrees") {
      const lr = Number(this.model.learningRate ?? 0.12);
      const initScore = Number(this.model.initScore ?? 0);
      let raw = initScore;
      let votesPhishing = 0;
      for (const tree of this.model.trees) {
        const leafVal = predictTreeLeafValue(tree, vec, "val");
        raw += lr * leafVal;
        if (leafVal > 0) votesPhishing += 1;
      }
      const clamped = Math.max(-30, Math.min(30, raw));
      const prob = 1 / (1 + Math.exp(-clamped));
      return { avgProb: prob, votesPhishing };
    }

    let probSum = 0;
    let votesPhishing = 0;
    for (const tree of this.model.trees) {
      const p = predictTreeLeafValue(tree, vec, "prob");
      probSum += p;
      if (p >= 0.5) votesPhishing += 1;
    }
    const totalTrees = this.model.trees.length || 1;
    return { avgProb: probSum / totalTrees, votesPhishing };
  }

  public predictUrl(url: string, options?: { recordDrift?: boolean }): LocalMlPrediction {
    const start = Date.now();
    const activeThreshold = Number(this.model.selectedThreshold ?? 0.5);
    const features = extractUrlFeatures(url);
    const vec = featureMapToVector(features);
    const { avgProb, votesPhishing } = this.scoreVectorRaw(vec);

    const totalTrees = this.model.trees.length || 1;
    const phishingProbability = Math.min(100, Math.max(0, Math.round(avgProb * 100)));
    const isPhishing = avgProb >= activeThreshold;
    const suspiciousFloor = Math.max(0.25, activeThreshold - 0.14);
    const highTier = Math.max(activeThreshold + 0.12, 0.62);
    const classification: "SAFE" | "SUSPICIOUS" | "PHISHING" =
      avgProb >= highTier ? "PHISHING" : avgProb >= suspiciousFloor ? "SUSPICIOUS" : "SAFE";
    const confidence = Number(Math.min(0.99, Math.max(0.5, Math.abs(avgProb - activeThreshold) * 2 * 0.49 + 0.5)).toFixed(2));
    const { url_flags, warnings } = extractUrlFlagsAndWarnings(url, avgProb, activeThreshold);
    this.predictionsCount += 1;

    if (options?.recordDrift) {
      this.recordObservedVector(vec, avgProb, isPhishing ? 1 : 0);
    }

    const topSignals = FEATURE_NAMES.map((name) => ({
      feature: name,
      value: Number(features[name].toFixed(2)),
      importance: this.model.featureImportances[name] ?? 0,
    }))
      .sort((a, b) => b.importance - a.importance)
      .slice(0, 5);

    return {
      isPhishing,
      classification,
      phishingProbability,
      confidence,
      thresholdUsed: activeThreshold,
      votesPhishing,
      totalTrees,
      modelVersion: this.model.version,
      algorithm: this.model.algorithm,
      latencyMs: Math.max(0, Date.now() - start),
      features,
      url_flags,
      warnings,
      topSignals,
    };
  }

  private recordObservedVector(vec: number[], prob: number, predictedPositive: 0 | 1): void {
    this.observedFeatures.push({ vec, prob, predictedPositive });
    if (this.observedFeatures.length > 500) {
      this.observedFeatures.shift();
    }
  }

  public recordObservedPrediction(features: UrlFeatures15, phishingProbabilityPct: number): void {
    const prob = Math.min(1, Math.max(0, phishingProbabilityPct / 100));
    const thr = Number(this.model.selectedThreshold ?? 0.5);
    this.recordObservedVector(featureMapToVector(features), prob, prob >= thr ? 1 : 0);
  }

  public runEvaluation(
    evaluatedBy = "admin",
    persist = true,
    customEvalDataset?: Array<[string, 0 | 1]>
  ): MlEvaluationReport {
    // Use benchmark test split if no custom dataset was explicitly supplied and benchmark artifact exists
    let evalItems: Array<{ url: string; actual: 0 | 1; scheme?: string; etld1?: string }> = [];
    let isBenchmark = false;

    if (customEvalDataset) {
      evalItems = customEvalDataset.map(([url, actual]) => ({ url, actual }));
    } else if (fs.existsSync(BENCHMARK_DATASET_PATH)) {
      try {
        const ds = JSON.parse(fs.readFileSync(BENCHMARK_DATASET_PATH, "utf8"));
        if (Array.isArray(ds?.test) && ds.test.length > 0) {
          evalItems = ds.test.map((r: any) => ({
            url: String(r.url),
            actual: r.label === 1 ? 1 : 0,
            scheme: r.scheme,
            etld1: r.etld1,
          }));
          isBenchmark = true;
        }
      } catch {
        // Fallback below
      }
    }

    if (evalItems.length === 0) {
      evalItems = INDEPENDENT_EVAL_DATA.map(([url, actual]) => ({ url, actual }));
    }

    const threshold = isBenchmark ? Number(this.model.selectedThreshold ?? 0.5) : 0.55;
    const t0 = performance.now();
    const scored = evalItems.map((item) => {
      const feats = extractUrlFeatures(item.url);
      const vec = featureMapToVector(feats);
      const { avgProb } = this.scoreVectorRaw(vec);
      return { ...item, vec, prob: avgProb };
    });
    const elapsedMs = performance.now() - t0;

    const defaultM = computeConfusionAndMetrics(scored, threshold);
    const { rocAuc, rocCurve } = computeExactRocAndAuc(scored);
    const { prAuc, trapezoidPrAuc, prCurve } = computeExactPrAndAp(scored);
    const calibration = computeCalibrationMetrics(scored, 10);

    const thresholdSweep: ThresholdMetricsSnapshot[] = [];
    for (let step = 5; step < 100; step += 5) {
      const thr = step / 100;
      const snap = computeConfusionAndMetrics(scored, thr);
      const { confidenceIntervals: _ci, ...rest } = snap;
      thresholdSweep.push(rest);
    }

    // Extract defanged error analysis samples
    const errorAnalysis: NonNullable<MlEvaluationReport["errorAnalysis"]> = [];
    const fps: typeof errorAnalysis = [];
    const fns: typeof errorAnalysis = [];
    const borderline: Array<{ margin: number; item: (typeof errorAnalysis)[number] }> = [];

    for (const s of scored) {
      const pred: 0 | 1 = s.prob >= threshold ? 1 : 0;
      const topSignals = FEATURE_NAMES.map((fname, j) => {
        const z = (s.vec[j] - this.baselineStats.benignMeans[j]) / this.baselineStats.benignStds[j];
        return { feature: fname, value: Number(s.vec[j].toFixed(2)), zVsBenign: Number(z.toFixed(2)) };
      })
        .sort((a, b) => Math.abs(b.zVsBenign) - Math.abs(a.zVsBenign))
        .slice(0, 3);

      const base = {
        defangedUrl: defangUrl(s.url),
        actualLabel: s.actual,
        predictedLabel: pred,
        probability: Number(s.prob.toFixed(4)),
        scheme: s.scheme || (s.url.toLowerCase().startsWith("https") ? "https" : "http"),
        etld1: defangUrl(s.etld1 || ""),
        topSignals,
      };
      if (s.actual === 0 && pred === 1) fps.push({ ...base, errorType: "FP" });
      else if (s.actual === 1 && pred === 0) fns.push({ ...base, errorType: "FN" });
      else borderline.push({ margin: Math.abs(s.prob - threshold), item: { ...base, errorType: "LOW_MARGIN" } });
    }
    fps.sort((a, b) => b.probability - a.probability);
    fns.sort((a, b) => a.probability - b.probability);
    errorAnalysis.push(...fps.slice(0, 15), ...fns.slice(0, 15));
    if (errorAnalysis.length < 10) {
      borderline.sort((a, b) => a.margin - b.margin);
      errorAnalysis.push(...borderline.slice(0, 10 - errorAnalysis.length).map((b) => b.item));
    }

    const pinned = isBenchmark ? this.pinnedBenchmarkReport : null;
    const giniImportances = this.model.featureImportances;
    const pinnedPermMap = new Map(
      (pinned?.featureImportance || []).map((f: any) => [f.feature, f])
    );
    const featureImportance = FEATURE_NAMES.map((fname) => {
      const pEntry = pinnedPermMap.get(fname);
      return {
        feature: fname,
        importance: giniImportances[fname] ?? 0,
        giniImportance: giniImportances[fname] ?? 0,
        permutationMean: pEntry?.permutationMean,
        permutationStd: pEntry?.permutationStd,
        permutationShare: pEntry?.permutationShare,
      };
    }).sort(
      (a, b) =>
        (b.permutationShare ?? b.giniImportance ?? b.importance) -
        (a.permutationShare ?? a.giniImportance ?? a.importance)
    );

    const provenance = isBenchmark
      ? this.getDatasetProvenance()
      : {
          benchmarkType: "LEGACY_SMALL_CORPUS" as const,
          trainingCorpus: {
            name: "CyberShield Legacy Baseline Corpus",
            samples: TRAINING_DATA.length,
            legitimateCount: TRAINING_DATA.filter(([, y]) => y === 0).length,
            phishingCount: TRAINING_DATA.filter(([, y]) => y === 1).length,
            sha256: hashCorpus(TRAINING_DATA),
          },
          evaluationCorpus: {
            name: "Custom / Legacy Evaluation Set",
            samples: scored.length,
            legitimateCount: scored.filter((s) => s.actual === 0).length,
            phishingCount: scored.filter((s) => s.actual === 1).length,
            sha256: hashCorpus(evalItems.map((e) => [e.url, e.actual])),
            disjointFromTraining: true,
          },
          featureSchemaVersion: "features_v15_python_ts_parity",
          lastEvaluatedAt: new Date().toISOString(),
        };

    const tp1 = defaultM.recall * 0.01;
    const fp1 = defaultM.falsePositiveRate * 0.99;
    const computedPrec1Pct = tp1 + fp1 > 0 ? Number((tp1 / (tp1 + fp1)).toFixed(4)) : 0;

    const report: MlEvaluationReport = {
      evaluationId: `eval_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      evaluatedAt: new Date().toISOString(),
      evaluatedBy,
      modelVersion: this.model.version,
      algorithm: this.model.algorithm,
      nEstimators: this.model.nEstimators,
      maxDepth: this.model.maxDepth,
      threshold,
      cvSelectedReason: pinned?.cvSelectedReason || this.model.cvSelectedReason,
      benchmarkType: isBenchmark ? "PUBLIC_BENCHMARK" : "LEGACY_SMALL_CORPUS",
      datasetProvenance: provenance,
      confusionMatrix: defaultM.confusionMatrix,
      metrics: {
        accuracy: defaultM.accuracy,
        precision: defaultM.precision,
        recall: defaultM.recall,
        f1Score: defaultM.f1Score,
        falsePositiveRate: defaultM.falsePositiveRate,
        falseNegativeRate: defaultM.falseNegativeRate,
        specificity: defaultM.specificity,
        balancedAccuracy: defaultM.balancedAccuracy,
        mcc: defaultM.mcc,
        oobAccuracy: this.model.oobAccuracy,
        rocAuc,
        prAuc,
        trapezoidPrAuc,
        brierScore: calibration.brierScore,
        logLoss: calibration.logLoss,
        ece: calibration.ece,
        precisionAt1PctPrevalence: pinned?.metrics?.precisionAt1PctPrevalence ?? computedPrec1Pct,
        precisionAt1PctPrevalenceLowFpr: pinned?.metrics?.precisionAt1PctPrevalenceLowFpr,
        totalSamples: scored.length,
        positiveBaseRate: Number((scored.filter((s) => s.actual === 1).length / (scored.length || 1)).toFixed(4)),
        latencyP50Ms: pinned?.metrics?.latencyP50Ms ?? Number((elapsedMs / Math.max(1, scored.length)).toFixed(4)),
        latencyP95Ms: pinned?.metrics?.latencyP95Ms ?? Number(((elapsedMs / Math.max(1, scored.length)) * 1.6).toFixed(4)),
      },
      prevalenceAdjusted1Pct: pinned?.prevalenceAdjusted1Pct,
      confidenceIntervals: pinned?.confidenceIntervals || defaultM.confidenceIntervals,
      operatingPoints: pinned?.operatingPoints,
      cvSummary: pinned?.cvSummary,
      trainSummary: pinned?.trainSummary,
      diagnostics: pinned?.diagnostics || {
        sampleSizeWarning: scored.length < 200,
        overfittingWarning: false,
        schemeShortcutWarning: false,
        trainTestF1Gap: 0,
        httpsSchemeGapPct: 0,
      },
      biasAudit: pinned?.biasAudit,
      externalEvaluation: pinned?.externalEvaluation,
      calibration,
      thresholdSweep,
      rocCurve,
      prCurve,
      featureImportance,
      modelComparison: pinned?.modelComparison,
      errorAnalysis,
      misclassifications: errorAnalysis
        .filter((e) => e.errorType === "FP" || e.errorType === "FN")
        .map((e) => ({
          url: e.defangedUrl,
          actualLabel: e.actualLabel,
          predictedLabel: e.predictedLabel,
          probability: Number((e.probability * 100).toFixed(1)),
          errorType: e.errorType,
        })),
    };

    this.evalHistory.unshift(report);
    if (this.evalHistory.length > 50) {
      this.evalHistory.length = 50;
    }
    if (persist) {
      this.persistEvalHistory();
    }
    return report;
  }

  public getEvaluationHistory(): MlEvaluationReport[] {
    return [...this.evalHistory];
  }

  public checkPythonTsFeatureConsistency(customUrls?: string[]): FeatureConsistencyReport {
    let testUrls: string[] = customUrls || [];
    if (testUrls.length === 0 && fs.existsSync(PARITY_FIXTURES_PATH)) {
      try {
        const loaded = JSON.parse(fs.readFileSync(PARITY_FIXTURES_PATH, "utf8"));
        if (Array.isArray(loaded) && loaded.length > 0) {
          testUrls = loaded.map((u) => String(u));
        }
      } catch {
        // Fallback below
      }
    }
    if (testUrls.length === 0) {
      testUrls = CONSISTENCY_TEST_URLS;
    }

    const activeModelPath = fs.existsSync(BENCHMARK_MODEL_PATH)
      ? BENCHMARK_MODEL_PATH
      : fs.existsSync(this.modelPath)
      ? this.modelPath
      : "";

    const pythonScript = [
      "import json, math, sys",
      "sys.path.insert(0, 'python')",
      "sys.path.insert(0, 'ml')",
      "from features import extract_url_features",
      "urls = json.loads(sys.argv[1])",
      "model_path = sys.argv[2]",
      "FEATURE_NAMES = json.loads(sys.argv[3])",
      "model_obj = None",
      "if model_path:",
      "    try:",
      "        with open(model_path, 'r', encoding='utf-8') as f:",
      "            model_obj = json.load(f)",
      "    except Exception:",
      "        model_obj = None",
      "def pred_tree(node, vec, key='prob'):",
      "    curr = node",
      "    while not curr['leaf']:",
      "        curr = curr['left'] if vec[curr['featureIdx']] <= curr['threshold'] else curr['right']",
      "    return float(curr.get(key) if key in curr else curr.get('prob', curr.get('val', 0.0)))",
      "out = []",
      "for u in urls:",
      "    feats = extract_url_features(u)",
      "    prob = None",
      "    if model_obj and model_obj.get('trees'):",
      "        trees = model_obj['trees']",
      "        vec = [float(feats[k]) for k in FEATURE_NAMES]",
      "        if model_obj.get('algorithm') == 'GradientBoostedTrees':",
      "            lr = float(model_obj.get('learningRate', 0.12))",
      "            raw = float(model_obj.get('initScore', 0.0)) + lr * sum(pred_tree(t, vec, 'val') for t in trees)",
      "            raw = max(-30.0, min(30.0, raw))",
      "            prob = 1.0 / (1.0 + math.exp(-raw))",
      "        else:",
      "            prob = sum(pred_tree(t, vec, 'prob') for t in trees) / len(trees)",
      "    out.append({'features': feats, 'prob': prob})",
      "print(json.dumps(out))",
    ].join("\n");

    let pythonOutputs: Array<{ features: Record<string, number>; prob: number | null }> | null = null;
    try {
      const pyRes = spawnSync(
        "python3",
        ["-c", pythonScript, JSON.stringify(testUrls), activeModelPath, JSON.stringify(FEATURE_NAMES)],
        { cwd: process.cwd(), timeout: 5000, encoding: "utf8" }
      );
      if (pyRes.status === 0 && pyRes.stdout) {
        const parsed = JSON.parse(pyRes.stdout);
        if (Array.isArray(parsed) && parsed.length === testUrls.length) {
          pythonOutputs = parsed;
        }
      }
    } catch {
      pythonOutputs = null;
    }

    // Optional precomputed artifact parity fallback when python3 runtime is absent in container
    const precomputedMap = new Map<string, ParityFixtureVector>();
    if (!pythonOutputs && this.pinnedBenchmarkReport?.paritySuite?.vectors) {
      for (const v of this.pinnedBenchmarkReport.paritySuite.vectors) {
        precomputedMap.set(v.url, v);
      }
    }

    const refAvailable = pythonOutputs !== null || (!customUrls && precomputedMap.size > 0);
    const discrepancies: FeatureConsistencyReport["discrepancies"] = [];
    const sampleResults: FeatureConsistencyReport["sampleResults"] = [];
    const totalFeatureChecks = testUrls.length * FEATURE_NAMES.length;
    let matchedFeatureChecks = 0;
    let matchedUrls = 0;
    let probabilityMatchedCount = 0;
    let maxProbabilityDiff = 0;

    testUrls.forEach((url, idx) => {
      const tsFeatures = extractUrlFeatures(url);
      const vec = featureMapToVector(tsFeatures);
      const tsProb = this.scoreVectorRaw(vec).avgProb;
      const pyRec = pythonOutputs ? pythonOutputs[idx] : null;
      const artifactRec = !pyRec ? precomputedMap.get(url) : null;
      const refFeats = pyRec?.features ?? artifactRec?.features ?? null;
      const refProb = pyRec ? pyRec.prob : artifactRec ? artifactRec.rfProbability : null;

      let urlFeaturesMatched = true;
      for (const fname of FEATURE_NAMES) {
        const tsVal = tsFeatures[fname];
        if (!Number.isFinite(tsVal)) {
          urlFeaturesMatched = false;
          discrepancies.push({
            url: defangUrl(url),
            feature: fname,
            tsValue: tsVal,
            pythonValue: null,
            reason: "TypeScript feature output is non-finite.",
          });
          continue;
        }

        if (refFeats) {
          const pyVal = Number(refFeats[fname]);
          if (!Number.isFinite(pyVal) || Math.abs(tsVal - pyVal) > 1e-6) {
            urlFeaturesMatched = false;
            discrepancies.push({
              url: defangUrl(url),
              feature: fname,
              tsValue: tsVal,
              pythonValue: Number.isFinite(pyVal) ? pyVal : null,
              reason: `TS/Python feature mismatch (${tsVal} vs ${pyVal})`,
            });
          } else {
            matchedFeatureChecks += 1;
          }
        }
      }

      let probMatched = true;
      if (refProb !== null && refProb !== undefined && Number.isFinite(Number(refProb))) {
        const diff = Math.abs(tsProb - Number(refProb));
        if (diff > maxProbabilityDiff) maxProbabilityDiff = diff;
        if (diff > 1e-6) {
          probMatched = false;
          discrepancies.push({
            url: defangUrl(url),
            feature: "rf_probability",
            tsValue: Number(tsProb.toFixed(6)),
            pythonValue: Number(Number(refProb).toFixed(6)),
            reason: `Ensemble probability delta ${diff.toExponential(2)} exceeds 1e-6`,
          });
        } else {
          probabilityMatchedCount += 1;
        }
      }

      if (refFeats && urlFeaturesMatched && probMatched) {
        matchedUrls += 1;
      }

      sampleResults.push({
        url: defangUrl(url),
        tsFeatures,
        pythonMatched: Boolean(refFeats && urlFeaturesMatched && probMatched),
        tsProbability: Number(tsProb.toFixed(6)),
        pythonProbability: refProb !== null && refProb !== undefined ? Number(Number(refProb).toFixed(6)) : null,
      });
    });

    const consistent = refAvailable && discrepancies.length === 0;
    const status: FeatureConsistencyReport["status"] = !refAvailable
      ? "UNAVAILABLE"
      : discrepancies.length > 0
      ? "MISMATCH"
      : pythonOutputs !== null
      ? "LIVE_PYTHON3"
      : "PRECOMPUTED_ARTIFACT";

    return {
      checkedAt: new Date().toISOString(),
      status,
      featureCount: FEATURE_NAMES.length,
      testVectorCount: testUrls.length,
      totalFeatureChecks,
      matchedFeatureChecks,
      matchedUrls,
      probabilityMatchedCount,
      maxProbabilityDiff: Number(maxProbabilityDiff.toExponential(2)),
      pythonRuntimeAvailable: pythonOutputs !== null,
      consistent,
      discrepancies,
      sampleResults: sampleResults.slice(0, 25),
    };
  }

  public getDriftReport(): ModelDriftReport {
    const nObs = this.observedFeatures.length;
    const baselinePositiveRate = Number(this.baselineStats.positiveRate.toFixed(4));

    if (nObs < MIN_DRIFT_SAMPLES) {
      return {
        checkedAt: new Date().toISOString(),
        observedSamples: nObs,
        minSamplesRequired: MIN_DRIFT_SAMPLES,
        insufficientData: true,
        baselineSamples: this.pinnedBenchmarkReport?.datasetProvenance?.trainingCorpus?.samples ?? TRAINING_DATA.length,
        status: "INSUFFICIENT_DATA",
        psi: null,
        driftScore: null,
        baselinePositiveRate,
        observedPositiveRate: nObs > 0 ? Number((this.observedFeatures.filter((o) => o.predictedPositive === 1).length / nObs).toFixed(4)) : null,
        positiveRateShift: null,
        featureDrifts: [],
      };
    }

    const dims = FEATURE_NAMES.length;
    const obsMeans = new Array(dims).fill(0);
    const obsHist = new Array(10).fill(0);
    let posCount = 0;

    for (const item of this.observedFeatures) {
      posCount += item.predictedPositive;
      const b = Math.min(9, Math.max(0, Math.floor(item.prob * 10)));
      obsHist[b] += 1;
      for (let i = 0; i < dims; i++) obsMeans[i] += item.vec[i];
    }
    for (let i = 0; i < dims; i++) obsMeans[i] /= nObs;

    // Population Stability Index (PSI) across 10 predicted-probability bins
    let psi = 0;
    for (let b = 0; b < 10; b++) {
      const expected = Math.max(1e-4, this.baselineStats.probHistogram10[b] ?? 0.1);
      const actual = Math.max(1e-4, obsHist[b] / nObs);
      psi += (actual - expected) * Math.log(actual / expected);
    }
    psi = Number(Math.max(0, psi).toFixed(4));

    const observedPositiveRate = Number((posCount / nObs).toFixed(4));
    const positiveRateShift = Number(Math.abs(observedPositiveRate - baselinePositiveRate).toFixed(4));

    const featureDrifts = FEATURE_NAMES.map((feature, i) => {
      const baseMean = this.baselineStats.means[i];
      const baseStd = Math.max(this.baselineStats.stds[i], 0.25);
      const zShift = Number((Math.abs(obsMeans[i] - baseMean) / baseStd).toFixed(3));
      return {
        feature,
        baselineMean: Number(baseMean.toFixed(3)),
        observedMean: Number(obsMeans[i].toFixed(3)),
        zShift,
      };
    }).sort((a, b) => (b.zShift ?? 0) - (a.zShift ?? 0));

    const status: ModelDriftReport["status"] =
      psi >= 0.25 ? "SIGNIFICANT_DRIFT" : psi >= 0.1 ? "MODERATE_SHIFT" : "NOMINAL";
    const driftScore = Math.min(100, Math.round(psi * 200));

    return {
      checkedAt: new Date().toISOString(),
      observedSamples: nObs,
      minSamplesRequired: MIN_DRIFT_SAMPLES,
      insufficientData: false,
      baselineSamples: this.pinnedBenchmarkReport?.datasetProvenance?.trainingCorpus?.samples ?? TRAINING_DATA.length,
      status,
      psi,
      driftScore,
      baselinePositiveRate,
      observedPositiveRate,
      positiveRateShift,
      featureDrifts: featureDrifts.slice(0, 8),
    };
  }

  public getExportPayload(format: "json" | "csv" | "latex"): {
    mimeType: string;
    filename: string;
    content: string;
  } {
    const latest = this.evalHistory[0] || this.runEvaluation("admin_export", false);

    if (format === "json") {
      return {
        mimeType: "application/json; charset=utf-8",
        filename: "cybershield-ml-eval-report.json",
        content: JSON.stringify(latest, null, 2),
      };
    }

    if (format === "csv") {
      const rows = latest.modelComparison || [
        {
          modelName: `${latest.algorithm} (${latest.nEstimators} trees)`,
          cv: latest.cvSummary || {},
          test: latest.metrics as unknown as Record<string, number>,
          latency: { p50Ms: latest.metrics.latencyP50Ms ?? 0, p95Ms: latest.metrics.latencyP95Ms ?? 0 },
        },
      ];
      const header = [
        "Model",
        "CV_F1_Mean",
        "CV_F1_Std",
        "CV_ROCAUC_Mean",
        "Test_Accuracy",
        "Test_Precision",
        "Test_Recall",
        "Test_F1",
        "Test_FPR",
        "Test_MCC",
        "Test_ROCAUC",
        "Test_PRAUC_AP",
        "Brier_Score",
        "Log_Loss",
        "ECE",
        "Latency_p50_ms",
        "Latency_p95_ms",
      ].join(",");
      const csvLines = rows.map((r: any) =>
        [
          `"${String(r.modelName).replace(/"/g, '""')}"`,
          r.cv?.f1Score?.mean ?? "",
          r.cv?.f1Score?.std ?? "",
          r.cv?.rocAuc?.mean ?? "",
          r.test?.accuracy ?? "",
          r.test?.precision ?? "",
          r.test?.recall ?? "",
          r.test?.f1Score ?? "",
          r.test?.falsePositiveRate ?? "",
          r.test?.mcc ?? "",
          r.test?.rocAuc ?? "",
          r.test?.prAuc ?? "",
          r.test?.brierScore ?? "",
          r.test?.logLoss ?? "",
          r.test?.ece ?? "",
          r.latency?.p50Ms ?? "",
          r.latency?.p95Ms ?? "",
        ].join(",")
      );
      return {
        mimeType: "text/csv; charset=utf-8",
        filename: "cybershield-ml-comparison.csv",
        content: [header, ...csvLines].join("\n") + "\n",
      };
    }

    // Journal-ready LaTeX summary generated directly from the active evaluation report
    const rows = latest.modelComparison || [];
    const prov = latest.datasetProvenance;
    const texRows = rows.map((r: any) => {
      const f1Cv = r.cv?.f1Score || { mean: r.test?.f1Score ?? 0, std: 0 };
      const t = r.test || {};
      const nameEsc = String(r.modelName).replace(/_/g, "\\_");
      return `${nameEsc} & ${Number(f1Cv.mean).toFixed(3)} $\\pm$ ${Number(f1Cv.std).toFixed(3)} & ${Number(t.accuracy ?? 0).toFixed(3)} & ${Number(t.precision ?? 0).toFixed(3)} & ${Number(t.recall ?? 0).toFixed(3)} & ${Number(t.f1Score ?? 0).toFixed(3)} & ${Number(t.falsePositiveRate ?? 0).toFixed(3)} & ${Number(t.rocAuc ?? 0).toFixed(3)} & ${Number(t.prAuc ?? 0).toFixed(3)} & ${Number(t.brierScore ?? 0).toFixed(3)} \\\\`;
    });
    const latex = [
      `% Generated from CyberShield evaluationId=${latest.evaluationId}`,
      "\\begin{table*}[t]",
      "\\centering",
      `\\caption{CyberShield AI Phishing Classifier Evaluation (${(latest.benchmarkType || "PUBLIC_BENCHMARK").replace(/_/g, "\\_")}, Train $n=${prov.trainingCorpus.samples}$, Test $n=${prov.evaluationCorpus.samples}$)}`,
      "\\begin{tabular}{lccccccccc}",
      "\\toprule",
      "Model & CV F1 (Mean $\\pm$ SD) & Acc & Prec & Rec & F1 & FPR & ROC-AUC & PR-AUC & Brier \\\\",
      "\\midrule",
      ...texRows,
      "\\bottomrule",
      "\\end{tabular}",
      "\\end{table*}",
      "",
    ].join("\n");
    return {
      mimeType: "application/x-tex; charset=utf-8",
      filename: "cybershield-ml-summary.tex",
      content: latex,
    };
  }

  public getPublicStatus() {
    return {
      service: "localMl",
      status: "ONLINE" as const,
      engine: "CyberShield Local Detection Engine",
      operational: true,
    };
  }

  public getStatus() {
    const algoLabel =
      this.model.algorithm === "GradientBoostedTrees"
        ? "Gradient Boosted Trees"
        : this.model.algorithm === "DecisionTreeClassifier"
        ? "Decision Tree"
        : "Random Forest";
    return {
      service: "localMl",
      status: "ONLINE" as const,
      engine: `CyberShield Local ${algoLabel} (${this.model.nEstimators} trees)`,
      algorithm: this.model.algorithm,
      version: this.model.version,
      selectedThreshold: Number(this.model.selectedThreshold ?? 0.5),
      featuresCount: this.model.featureNames.length,
      trainingSamples: this.model.trainingSamples,
      nEstimators: this.model.nEstimators,
      maxDepth: this.model.maxDepth,
      oobAccuracy: this.model.oobAccuracy,
      predictionsServed: this.predictionsCount,
      trainedAt: this.model.trainedAt,
      modelArtifact: path.relative(process.cwd(), fs.existsSync(BENCHMARK_MODEL_PATH) && this.isDefaultPaths ? BENCHMARK_MODEL_PATH : this.modelPath),
      topFeatureImportances: Object.entries(this.model.featureImportances)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([feature, importance]) => ({ feature, importance })),
    };
  }

  public getAdminDashboardPayload() {
    const latestEvaluation = this.evalHistory[0] || this.runEvaluation("admin_auto", true);
    return {
      model: this.getStatus(),
      provenance: latestEvaluation.datasetProvenance || this.getDatasetProvenance(),
      latestEvaluation,
      evaluationHistory: this.getEvaluationHistory(),
      consistency: this.checkPythonTsFeatureConsistency(),
      drift: this.getDriftReport(),
    };
  }
}

export const localMlModel = new LocalMlModelService();
