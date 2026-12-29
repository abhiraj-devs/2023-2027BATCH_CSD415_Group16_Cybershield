export interface User {
  id: string;
  name: string;
  email: string;
  role: string;
  emailVerified?: boolean;
}

export interface DashboardSummary {
  totalScans: number;
  phishingThreats: number;
  malwareThreats: number;
  emailThreats?: number;
  activeAnomalies: number;
  criticalAlerts: number;
  threatIntelItems: number;
  systemStatus: 'Operational' | 'Elevated Threat Activity' | 'Critical Security Incident';
  lastSync: string;
}

export interface EmailAuthCheck {
  protocol: "SPF" | "DKIM" | "DMARC";
  status: "PASS" | "FAIL" | "SOFTFAIL" | "NEUTRAL" | "NONE" | "TEMPERROR" | "PERMERROR" | "UNKNOWN";
  headerEvidence: string;
  dnsRecordFound: boolean;
  dnsRecordSnippet?: string;
  policy?: string;
  selector?: string;
  domain?: string;
  details: string;
}

export interface EmailSpoofingFlag {
  type: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  title: string;
  evidence: string;
}

export interface EmailExtractedLink {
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
  sizeBytes?: number;
  sha256?: string;
}

export interface EmailRenderEngineMeta {
  provider: string;
  endpoint: string;
  status: "ONLINE" | "DEGRADED";
  cloudStatus: "ONLINE" | "TIMEOUT" | "OFFLINE";
  latencyMs: number;
  rawVerdict?: string;
  rawRiskScore?: number;
  error?: string;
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
  spoofingFlags: EmailSpoofingFlag[];
  links: EmailExtractedLink[];
  attachments: EmailAttachmentInfo[];
  urgencySignals: string[];
  summary: string;
  aiExplanation?: string;
  aiSource?: "GEMINI" | "DETERMINISTIC_FALLBACK";
  aiModel?: string;
  recommendations: string[];
  rawHeadersPreview: string;
  renderEngine?: EmailRenderEngineMeta;
}

export interface PipelineFeedStat {
  id: string;
  name: string;
  endpoint: string;
  mode: "LIVE" | "KEY_REQUIRED" | "DISABLED";
  status: "IDLE" | "RUNNING" | "SYNCED" | "DEGRADED" | "STANDBY";
  lastRun: string | null;
  lastLatencyMs: number | null;
  ingestedCount: number;
  totalIngested: number;
  lastError: string | null;
}

export interface PipelineRunLog {
  id: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  trigger: "AUTO" | "MANUAL" | "STARTUP";
  addedCount: number;
  feedResults: Array<{ id: string; status: string; added: number; latencyMs: number; error?: string }>;
}

export interface PipelineStatus {
  enabled: boolean;
  isRunning: boolean;
  intervalMinutes: number;
  totalCycles: number;
  totalIngested: number;
  lastCycleAt: string | null;
  nextCycleAt: string | null;
  feeds: PipelineFeedStat[];
  recentLogs: PipelineRunLog[];
}

export interface ExtensionFileEntry {
  name: string;
  description: string;
  content: string;
}

export interface ExtensionCheckResult {
  url: string;
  domain: string;
  riskScore: number;
  classification: "SAFE" | "SUSPICIOUS" | "PHISHING";
  reasons: string[];
  matchedThreatFeed: boolean;
  checkedAt: string;
  source: string;
}

export type AlertSeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type AlertLifecycleStatus = 'NEW' | 'ACKNOWLEDGED' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
export type AlertRouteTarget = 'dashboard' | 'phishing' | 'emailPhishing' | 'malware' | 'network' | 'threatIntel';

export interface AlertNote {
  id: string;
  author: string;
  text: string;
  createdAt: string;
}

export interface AlertMetadata {
  cveId?: string;
  indicator?: string;
  indicatorCount?: number;
  routeTarget?: AlertRouteTarget;
  riskScore?: number;
  engineRatio?: string;
  sourceUrl?: string;
  isSimulated?: boolean;
}

export interface SecurityAlert {
  id: string;
  eventType: string;
  severity: 'INFO' | AlertSeverityLevel;
  status?: AlertLifecycleStatus;
  title: string;
  description?: string;
  message: string;
  source: string;
  acknowledged: boolean;
  fingerprint?: string;
  occurrenceCount?: number;
  firstSeenAt?: string;
  lastSeenAt?: string;
  webhookStatus: 'sent' | 'failed' | 'pending' | 'disabled' | 'filtered_threshold' | 'skipped_dedupe' | 'rate_limited';
  webhookError?: string;
  createdAt: string;
  updatedAt?: string;
  acknowledgedBy?: string;
  acknowledgedAt?: string;
  resolvedBy?: string;
  resolvedAt?: string;
  notes?: AlertNote[];
  metadata?: AlertMetadata;
  timestamp?: string;
}

export interface AlertCounts {
  total: number;
  unacknowledged: number;
  acknowledged: number;
  investigating: number;
  resolved: number;
  falsePositive: number;
  bySeverity: Record<AlertSeverityLevel, number>;
  sources: string[];
}

export interface WebhookDeliveryLogEntry {
  id: string;
  channel: 'discord' | 'slack';
  alertId: string;
  alertTitle: string;
  isTest: boolean;
  status: 'SENT' | 'FAILED' | 'FILTERED_THRESHOLD' | 'SKIPPED_DEDUPE' | 'RATE_LIMITED';
  httpStatus: number | null;
  errorSummary: string | null;
  sentAt: string;
}

export interface AlertIntegrationConfig {
  alertThreshold: AlertSeverityLevel;
  notificationsEnabled: boolean;
  discord: { configured: boolean; maskedUrl: string };
  slack: { configured: boolean; maskedUrl: string };
  browserPush: { status: 'READY' | 'ENABLED' | 'NOT_SUBSCRIBED' };
  recentDeliveries: WebhookDeliveryLogEntry[];
  updatedAt?: string;
  role?: 'guest' | 'analyst' | 'admin';
  scope?: 'global' | 'personal' | 'locked';
}

export interface NetworkEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  protocol: 'TCP' | 'UDP' | 'HTTPS' | 'DNS' | 'SSH' | 'ICMP';
  port: number;
  bytes: number;
  packets: number;
  bandwidthMbps: number;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  anomalyScore: number;
  eventType: string;
}

export interface ThreatItem {
  id: string;
  source: string;
  sourceOrigin: {
    name: string;
    type: string;
    endpoint: string;
    externalUrl?: string;
    attribution: string;
    ingestionMethod: string;
    ingestedAt: string;
    rawId?: string;
  };
  indicatorType: 'CVE' | 'IP' | 'DOMAIN' | 'HASH';
  indicator: string;
  indicators: string[];
  threatName: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  description: string;
  cveId?: string;
  publishedAt: string;
  updatedAt: string;
  vtStats?: {
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
    total: number;
  };
  localSocDetails?: {
    sensorNode?: string;
    detectionRule?: string;
    destinationIp?: string;
    port?: number;
  };
  certStreamDetails?: {
    issuer?: string;
    certTransparencyLog?: string;
    sanDomains?: string[];
    suspicionReason?: string;
  };
}

export interface PhishingFeatureSummary {
  urlLength: number;
  hostnameLength: number;
  dotsCount: number;
  hyphensCount: number;
  hasHttps: boolean;
  isIpAddress: boolean;
  suspiciousKeywordsCount: number;
  specialCharsCount: number;
}

export interface DualEngineData {
  engine1: {
    name: string;
    endpoint: string;
    isPhishing: boolean;
    probability: number;
    features: Record<string, any>;
    status: string;
    latencyMs?: number;
  };
  engine2: {
    name: string;
    riskScore: number;
    classification: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
    confidence: number;
    featureSummary: PhishingFeatureSummary;
  };
  consensus: {
    agreement: 'FULL_AGREEMENT' | 'DISAGREEMENT' | 'PARTIAL';
    finalVerdict: 'CONFIRMED_PHISHING' | 'SUSPICIOUS' | 'VERIFIED_SAFE';
    combinedScore: number;
    confidence: number;
    description: string;
  };
}

export interface PhishingScan {
  id: string;
  userEmail: string;
  url: string;
  riskScore: number;
  classification: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
  confidence: number;
  featureSummary: PhishingFeatureSummary;
  aiExplanation: string;
  modelVersion: string;
  scannedAt: string;
  dualEngine?: DualEngineData;
}

export type VtStatus = "OK" | "NOT_FOUND" | "RATE_LIMITED" | "UNCONFIGURED" | "ERROR";
export type MalwareVerdict = "CLEAN" | "SUSPICIOUS" | "MALICIOUS" | "UNKNOWN";

export interface MagicByteInfo {
  detectedType: string;
  category: "EXECUTABLE" | "ARCHIVE" | "DOCUMENT" | "IMAGE" | "SCRIPT" | "DATA" | "UNKNOWN";
  magicHex: string;
  description: string;
  expectedExtensions: string[];
}

export interface FilenameSpoofingInfo {
  sanitizedName: string;
  originalHasRlo: boolean;
  originalHasControlChars: boolean;
  hasDoubleExtension: boolean;
  doubleExtensionDetail?: string;
  extensionMismatch: boolean;
  declaredExtension: string;
  mismatchReason?: string;
}

export interface PeSectionInfo {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawPointer: number;
  entropy: number;
  characteristics: number;
  permissions: string;
  isRwx: boolean;
  isPackedName: boolean;
  isSizeAnomaly: boolean;
}

export interface PeHeaderInfo {
  isValidPe: boolean;
  format: "PE32" | "PE32+" | "UNKNOWN";
  machine: string;
  subsystem: string;
  compileTimestamp: string | null;
  timestampAnomaly?: string;
  numberOfSections: number;
  entryPointRva: number;
  sections: PeSectionInfo[];
  packedSectionFlags: string[];
}

export interface SuspiciousApiHit {
  category: "INJECTION" | "EVASION" | "PERSISTENCE" | "KEYLOGGING" | "DOWNLOAD_EXEC" | "CRYPTO_RANSOM" | "POWERSHELL";
  indicator: string;
}

export interface StaticForensicsResult {
  fileSize: number;
  bytesInspected: number;
  truncated: boolean;
  magicBytes: MagicByteInfo;
  filenameAnalysis: FilenameSpoofingInfo;
  entropy: number;
  entropyClassification: string;
  peInfo: PeHeaderInfo | null;
  suspiciousApis: SuspiciousApiHit[];
  extractedUrls: string[];
  extractedIps: string[];
  suspiciousStrings: string[];
  heuristicRiskScore: number;
  heuristicReasons: string[];
}

export interface EngineVerdict {
  engine: string;
  category: "malicious" | "suspicious" | "undetected" | "harmless" | "timeout" | "unsupported";
  result: string;
}

export interface MalwareBazaarInfo {
  found: boolean;
  signature?: string;
  fileType?: string;
  tags?: string[];
  firstSeen?: string;
  reporter?: string;
}

export interface MalwareQuotaInfo {
  remaining: number;
  limit: number;
  windowResetSec: number;
  configured: boolean;
}

export interface MalwareScan {
  id: string;
  userEmail: string;
  filename: string;
  sha256: string;
  md5?: string;
  sha1?: string;
  fileSize?: number;
  source?: "FILE" | "HASH";
  scanStatus: 'completed' | 'scanning' | 'queued';
  verdict?: MalwareVerdict;
  malicious: boolean;
  detectionCount: number;
  suspiciousCount?: number;
  totalEngines: number;
  threatName?: string;
  vtStatus?: VtStatus;
  vtPermalink?: string;
  lastAnalysisStats?: {
    malicious: number;
    suspicious: number;
    undetected: number;
    harmless: number;
    timeout: number;
    unsupported: number;
  };
  meaningfulName?: string;
  typeDescription?: string;
  signatureInfo?: string;
  firstSubmissionDate?: string;
  lastAnalysisDate?: string;
  reputation?: number;
  engines?: EngineVerdict[];
  localIocMatch?: boolean;
  localIocDetails?: string;
  malwareBazaar?: MalwareBazaarInfo | null;
  staticAnalysis?: StaticForensicsResult | null;
  aiSummary?: string;
  aiSource?: "GEMINI" | "DETERMINISTIC_FALLBACK";
  cached?: boolean;
  quota?: MalwareQuotaInfo;
  scannedAt: string;
}

export interface VulnerabilityAsset {
  id: string;
  name: string;
  type: 'Gateway' | 'Database' | 'Container' | 'VM';
  status: 'pending' | 'scanning' | 'vulnerable' | 'secure';
  exposure: number;
  cveList?: string[];
  lastScanned?: string;
}

export interface CrowdsourcedThreat {
  id: string;
  url: string;
  reportedBy: string;
  reportedAt: string;
  status: 'PENDING' | 'VERIFIED' | 'DISCARDED';
}

export interface QuickScanResult {
  id: string;
  inputType: 'URL' | 'HASH_MD5' | 'HASH_SHA1' | 'HASH_SHA256' | 'IP' | 'DOMAIN' | string;
  query: string;
  normalizedQuery?: string;
  verdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'PHISHING' | string;
  threatLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
  threatName?: string;
  riskScore: number;
  confidence: number;
  analysisSummary: string;
  enginesDetected: number;
  enginesTotal: number;
  tags?: string[];
  vendorDetections?: Array<{ engine: string; category: string; result: string }>;
  details?: any;
  scannedAt: string;
}

