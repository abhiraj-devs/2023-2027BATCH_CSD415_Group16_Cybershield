export type ProtectionMode = "strict" | "smart";
export type FailMode = "open" | "closed";
export type VerdictType =
  | "VERIFIED_SAFE"
  | "SUSPICIOUS"
  | "CONFIRMED_PHISHING"
  | "BLOCKLIST_MATCH"
  | "OFFLINE_ALLOW"
  | "OFFLINE_BLOCK"
  | "ALLOWLISTED";

export type CloudStatus = "ONLINE" | "TIMEOUT" | "OFFLINE" | "UNKNOWN";

export interface DualEngineDetails {
  engine1: {
    name: string;
    endpoint?: string;
    isPhishing: boolean;
    probability: number;
    status: CloudStatus | string;
    latencyMs?: number;
  };
  engine2: {
    name: string;
    riskScore: number;
    classification: "SAFE" | "SUSPICIOUS" | "PHISHING";
    confidence: number;
    featureSummary?: Record<string, number | boolean>;
  };
  consensus: {
    agreement: "FULL_AGREEMENT" | "DISAGREEMENT" | "PARTIAL";
    finalVerdict: "CONFIRMED_PHISHING" | "SUSPICIOUS" | "VERIFIED_SAFE";
    combinedScore: number;
    confidence: number;
    description: string;
  };
}

export interface ScanVerdict {
  id: string;
  url: string;
  domain: string;
  verdict: VerdictType;
  riskScore: number;
  classification: "SAFE" | "SUSPICIOUS" | "PHISHING";
  matchedThreatFeed: boolean;
  threatSource?: string | null;
  cloudStatus: CloudStatus;
  indicators: string[];
  aiExplanation: string;
  scannedAt: string;
  fromCache?: boolean;
  dualEngine?: DualEngineDetails;
}

export interface ExtensionSettings {
  apiBaseUrl: string;
  apiKey: string;
  enabled: boolean;
  mode: ProtectionMode;
  failMode: FailMode;
  stripQueryParams: boolean;
  notifications: boolean;
  allowlist: string[];
}

export interface CacheEntry {
  verdict: ScanVerdict;
  cachedAt: number;
  expiresAt: number;
  lastAccessedAt: number;
}

export interface BlocklistRule {
  id: number;
  priority: number;
  kind: "block_domain" | "block_url" | "allow_domain";
  value: string;
}

export interface BlocklistSyncState {
  version: string | null;
  etag: string | null;
  lastSyncAt: string | null;
  ruleCount: number;
  domainCount: number;
  urlCount: number;
  lastError: string | null;
}

export interface ExtensionStats {
  dateKey: string;
  scannedToday: number;
  blockedToday: number;
}

export interface HeuristicResult {
  score: number;
  suspicious: boolean;
  entropy: number;
  isIpHost: boolean;
  isPunycode: boolean;
  subdomainCount: number;
  indicators: string[];
}

export interface TabBadgeState {
  tabId: number;
  url: string;
  domain: string;
  status: "safe" | "suspicious" | "blocked" | "allowlisted" | "offline" | "paused" | "scanning";
  riskScore?: number;
  verdict?: ScanVerdict;
  updatedAt: number;
}

export interface BypassEntry {
  tabId: number;
  normalizedUrl: string;
  domain: string;
  expiresAt: number;
  allowSubresources?: boolean;
}
