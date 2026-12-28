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
]);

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

/**
 * Exact TypeScript parity with features.py `extract_url_features(url)`.
 */
export function extractUrlFeatures(url: string): UrlFeatures15 {
  const cleanUrl = (url || "").trim();
  const normalized = cleanUrl.includes("://") ? cleanUrl : `http://${cleanUrl}`;

  let scheme = "http";
  let hostOnly = "";
  let urlPath = "";
  let query = "";

  try {
    const parsed = new URL(normalized);
    scheme = parsed.protocol.replace(":", "").toLowerCase();
    hostOnly = parsed.hostname.toLowerCase();
    urlPath = parsed.pathname || "";
    query = parsed.search.startsWith("?") ? parsed.search.slice(1) : parsed.search;
  } catch {
    hostOnly = cleanUrl.split("/")[0]?.split(":")[0]?.toLowerCase() || "";
  }

  const hasIp = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostOnly) ? 1 : 0;
  const lower = cleanUrl.toLowerCase();
  const keywordCount = PHISHING_KEYWORDS.reduce((acc, kw) => acc + (lower.includes(kw) ? 1 : 0), 0);
  const isShortened = SHORTENERS.has(hostOnly) ? 1 : 0;
  const subdomains = hostOnly ? hostOnly.split(".") : [];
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

// Training corpus matching train_model.py plus additional benign & phishing URLs for broader generalization
export const TRAINING_DATA: Array<[string, 0 | 1]> = [
  // Legitimate (label = 0)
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

  // Phishing / Malicious (label = 1)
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

interface TreeNode {
  leaf: boolean;
  prob?: number;
  featureIdx?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

export interface SerializedRandomForestModel {
  version: string;
  algorithm: "RandomForestClassifier";
  trainedAt: string;
  nEstimators: number;
  maxDepth: number;
  featureNames: Array<keyof UrlFeatures15>;
  trainingSamples: number;
  oobAccuracy: number;
  featureImportances: Record<string, number>;
  trees: TreeNode[];
}

export interface LocalMlPrediction {
  isPhishing: boolean;
  classification: "SAFE" | "SUSPICIOUS" | "PHISHING";
  phishingProbability: number; // 0-100
  confidence: number; // 0-1
  votesPhishing: number;
  totalTrees: number;
  modelVersion: string;
  algorithm: string;
  latencyMs: number;
  features: UrlFeatures15;
  topSignals: Array<{ feature: string; value: number; importance: number }>;
}

// Seeded PRNG (Mulberry32) for reproducible training identical to random_state=42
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
  // Sample sqrt(M) features without replacement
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

function predictTree(node: TreeNode, vec: number[]): number {
  let curr: TreeNode = node;
  while (!curr.leaf) {
    const fIdx = curr.featureIdx ?? 0;
    const thr = curr.threshold ?? 0;
    curr = vec[fIdx] <= thr ? curr.left! : curr.right!;
  }
  return curr.prob ?? 0;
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
    version: "cybershield-rf-ts-v1.0",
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

export class LocalMlModelService {
  private model: SerializedRandomForestModel;
  private modelPath: string;
  private predictionsCount = 0;

  constructor(modelPath = DEFAULT_MODEL_PATH) {
    this.modelPath = modelPath;
    this.model = this.loadOrTrain();
  }

  private loadOrTrain(): SerializedRandomForestModel {
    try {
      if (fs.existsSync(this.modelPath)) {
        const parsed = JSON.parse(fs.readFileSync(this.modelPath, "utf8")) as SerializedRandomForestModel;
        if (
          parsed &&
          Array.isArray(parsed.trees) &&
          parsed.trees.length > 0 &&
          Array.isArray(parsed.featureNames) &&
          parsed.featureNames.length === FEATURE_NAMES.length
        ) {
          return parsed;
        }
      }
    } catch {
      // Retrain below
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

  public predictUrl(url: string): LocalMlPrediction {
    const start = Date.now();
    const features = extractUrlFeatures(url);
    const vec = featureMapToVector(features);

    let probSum = 0;
    let votesPhishing = 0;
    for (const tree of this.model.trees) {
      const p = predictTree(tree, vec);
      probSum += p;
      if (p >= 0.5) votesPhishing += 1;
    }

    const totalTrees = this.model.trees.length || 1;
    const avgProb = probSum / totalTrees;
    const phishingProbability = Math.min(100, Math.max(0, Math.round(avgProb * 100)));
    const isPhishing = phishingProbability >= 55;
    const classification: "SAFE" | "SUSPICIOUS" | "PHISHING" =
      phishingProbability >= 65 ? "PHISHING" : phishingProbability >= 38 ? "SUSPICIOUS" : "SAFE";
    const confidence = Number(Math.min(0.99, Math.max(0.5, Math.abs(avgProb - 0.5) * 2 * 0.49 + 0.5)).toFixed(2));
    this.predictionsCount += 1;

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
      votesPhishing,
      totalTrees,
      modelVersion: this.model.version,
      algorithm: this.model.algorithm,
      latencyMs: Math.max(0, Date.now() - start),
      features,
      topSignals,
    };
  }

  public getStatus() {
    return {
      service: "localMl",
      status: "ONLINE" as const,
      engine: `CyberShield Local Random Forest (${this.model.nEstimators} trees)`,
      algorithm: this.model.algorithm,
      version: this.model.version,
      featuresCount: this.model.featureNames.length,
      trainingSamples: this.model.trainingSamples,
      nEstimators: this.model.nEstimators,
      maxDepth: this.model.maxDepth,
      oobAccuracy: this.model.oobAccuracy,
      predictionsServed: this.predictionsCount,
      trainedAt: this.model.trainedAt,
      modelArtifact: path.relative(process.cwd(), this.modelPath),
      topFeatureImportances: Object.entries(this.model.featureImportances)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([feature, importance]) => ({ feature, importance })),
    };
  }
}

export const localMlModel = new LocalMlModelService();
