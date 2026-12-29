export type RbacRole = "ADMIN" | "SOC_ANALYST" | "SECURITY_VIEWER" | "GUEST";

export interface User {
  id: string;
  name: string;
  email: string;
  role: string;
  rbacRole?: RbacRole;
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
  mlPhishingProbability?: number;
  mlModelVersion?: string;
  mlThresholdPct?: number;
  url_flags?: string[];
  warnings?: string[];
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
  phishingProbability?: number;
  url_flags?: string[];
  warnings?: string[];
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

export type EvidenceRefType = "URL" | "HASH" | "DOMAIN" | "IP" | "LOG" | "TICKET" | "OTHER";

export interface AlertEvidenceReference {
  id: string;
  type: EvidenceRefType;
  value: string;
  note?: string;
  addedBy: string;
  addedAt: string;
}

export interface IncidentTimelineEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorRole: string;
  eventType:
    | "INCIDENT_CREATED"
    | "ANALYST_ASSIGNED"
    | "ANALYST_REASSIGNED"
    | "INVESTIGATION_STARTED"
    | "STATUS_CHANGED"
    | "SEVERITY_CHANGED"
    | "NOTE_ADDED"
    | "EVIDENCE_ADDED"
    | "AI_EXPLAINED"
    | "INCIDENT_RESOLVED";
  summary: string;
  details?: Record<string, any>;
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
  resolutionReason?: string;
  assignee?: string;
  assignedBy?: string;
  assignedAt?: string;
  notes?: AlertNote[];
  evidenceRefs?: AlertEvidenceReference[];
  timeline?: IncidentTimelineEntry[];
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
  role?: 'guest' | 'viewer' | 'analyst' | 'admin';
  rbacRole?: RbacRole;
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

export type DetailedPhishingClassification = "MALICIOUS" | "SUSPICIOUS" | "BENIGN" | "INCONCLUSIVE";

export interface PhishingScan {
  id: string;
  userEmail: string;
  url: string;
  riskScore: number;
  classification: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
  detailedClassification?: DetailedPhishingClassification;
  detectionReasons?: string[];
  confidence: number;
  featureSummary: PhishingFeatureSummary;
  aiExplanation: string;
  modelVersion: string;
  scannedAt: string;
  dualEngine?: DualEngineData & {
    engine3?: {
      name: string;
      riskScore: number;
      classification: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
      reasons?: string[];
    };
  };
}

export type FalsePositiveReviewStatus =
  | "PENDING_REVIEW"
  | "CONFIRMED_FALSE_POSITIVE"
  | "REJECTED_MALICIOUS"
  | "NEEDS_MORE_EVIDENCE";

export interface FalsePositiveReport {
  id: string;
  scanId: string;
  url: string;
  reportedClassification: string;
  detailedClassification: DetailedPhishingClassification;
  combinedScore: number;
  reportedBy: string;
  reportedReason: string;
  engineComparison: {
    cloudProbability: number;
    cloudStatus: string;
    localRfProbability: number;
    heuristicScore: number;
    detectionReasons: string[];
  };
  status: FalsePositiveReviewStatus;
  quarantinedFromTraining: boolean;
  createdAt: string;
  updatedAt: string;
  reviewedBy?: string;
  reviewedAt?: string;
  analystDecisionNote?: string;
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
  uploadSecurity?: {
    sanitizedFilename: string;
    magicByteType: string;
    mimeValidated: boolean;
    extensionMismatch: boolean;
    archiveInspected: boolean;
    archiveSummary?: {
      entryCount: number;
      totalCompressedBytes: number;
      totalUncompressedBytes: number;
      maxRatio: number;
    };
    tempStorageIsolatedAndCleaned: boolean;
    executed: boolean;
  };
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

export type RbacUserStatus = "ACTIVE" | "SUSPENDED";

export interface ManagedUserRecord {
  uid: string | null;
  email: string;
  displayName: string;
  role: RbacRole;
  status?: RbacUserStatus;
  preAssigned?: boolean;
  reason?: string;
  assignedBy: string;
  assignedAt: string;
  updatedBy?: string;
  updatedAt?: string;
  lastLoginAt: string;
  lastSeenAt?: string;
  isPrimaryAdmin?: boolean;
  immutableAdmin?: boolean;
}

export interface MlDatasetProvenance {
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

export interface MlThresholdMetricsSnapshot {
  threshold: number;
  confusionMatrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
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
  datasetProvenance: MlDatasetProvenance & Record<string, any>;
  confusionMatrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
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
      default_0_50?: MlThresholdMetricsSnapshot;
      val_best_f1?: MlThresholdMetricsSnapshot;
      val_low_fpr?: MlThresholdMetricsSnapshot;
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
  thresholdSweep?: MlThresholdMetricsSnapshot[];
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
  status?: "LIVE_PYTHON3" | "PRECOMPUTED_ARTIFACT" | "MISMATCH" | "UNAVAILABLE";
  featureCount: number;
  testVectorCount: number;
  totalFeatureChecks?: number;
  matchedFeatureChecks?: number;
  matchedUrls?: number;
  probabilityMatchedCount?: number;
  maxProbabilityDiff?: number;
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
    tsFeatures: Record<string, number>;
    pythonMatched: boolean;
    tsProbability?: number;
    pythonProbability?: number | null;
  }>;
}

export interface ModelDriftReport {
  checkedAt: string;
  observedSamples: number;
  minSamplesRequired?: number;
  insufficientData?: boolean;
  baselineSamples: number;
  status: "INSUFFICIENT_DATA" | "NOMINAL" | "MODERATE_SHIFT" | "SIGNIFICANT_DRIFT" | "MODERATE_DRIFT" | "HIGH_DRIFT";
  psi?: number | null;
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

export interface MlModelStatusPayload {
  service: "localMl";
  status: "ONLINE";
  engine: string;
  algorithm: string;
  version: string;
  selectedThreshold?: number;
  featuresCount: number;
  trainingSamples: number;
  nEstimators: number;
  maxDepth: number;
  oobAccuracy: number;
  predictionsServed: number;
  trainedAt: string;
  modelArtifact: string;
  topFeatureImportances: Array<{ feature: string; importance: number }>;
}

export interface MlDashboardPayload {
  model: MlModelStatusPayload;
  provenance: MlDatasetProvenance;
  latestEvaluation: MlEvaluationReport;
  evaluationHistory: MlEvaluationReport[];
  consistency: FeatureConsistencyReport;
  drift: ModelDriftReport;
}

export type ServiceHealthStatus =
  | "OPERATIONAL"
  | "CONFIGURED"
  | "DEGRADED"
  | "UNCONFIGURED"
  | "DOWN";

export interface SystemServiceCheck {
  id: string;
  name: string;
  status: ServiceHealthStatus;
  latencyMs: number | null;
  probeMode?: "LOCAL" | "PASSIVE_CACHED" | "LIVE_PROBE";
  lastProbedAt?: string | null;
  cooldownRemainingSec?: number;
  detail: string;
  checkedAt: string;
  metadata?: Record<string, any>;
}

export interface RecordedRequestError {
  id: string;
  requestId: string;
  timestamp: string;
  method: string;
  path: string;
  statusCode: number;
  statusClass?: "4xx" | "5xx";
  durationMs?: number;
  actorEmail?: string;
  actorRole?: string;
  errorCode?: string;
  message: string;
  stackPreview?: string;
}

export interface SystemHealthSnapshot {
  checkedAt: string;
  lastProbedAt?: string | null;
  overallStatus: "OPERATIONAL" | "DEGRADED" | "DOWN";
  uptimeSec: number;
  port?: number;
  nodeEnv?: string;
  memoryRssMb: number;
  heapUsedMb?: number;
  heapTotalMb?: number;
  nodeVersion: string;
  storageDurability?: {
    mode: "LOCAL_DISK" | "CLOUD_PERSISTED";
    label: string;
    ephemeralWarning: string;
  };
  totalRequests: number;
  recentErrorsCount: number;
  recent4xxCount?: number;
  telemetry?: {
    totalRequests: number;
    statusBreakdown: {
      s2xx: number;
      s3xx: number;
      s4xx: number;
      s429: number;
      s5xx: number;
    };
    latencyP50Ms: number;
    latencyP95Ms: number;
    recent5xxCount: number;
    recent4xxCount: number;
    topRoutes: Array<{
      route: string;
      count: number;
      errorCount: number;
      p95Ms: number;
      avgMs: number;
    }>;
  };
  services: SystemServiceCheck[];
  recentErrors: RecordedRequestError[];
}

export interface BackupManifest {
  backupId: string;
  createdAt: string;
  createdBy: string;
  triggerType?: "MANUAL" | "PRE_RESTORE";
  storageMode?: "LOCAL_DISK";
  secretsExcluded?: boolean;
  redactedFields?: string[];
  fileCount: number;
  totalBytes: number;
  files: Array<{
    filename: string;
    sha256: string;
    sizeBytes: number;
    recordCount?: number;
  }>;
  manifestSha256: string;
  hmacSigned?: boolean;
  manifestHmac?: string;
}

export interface BackupVerificationResult {
  backupId: string;
  valid: boolean;
  checkedAt: string;
  manifestIntegrityOk: boolean;
  hmacValid?: boolean | null;
  verifiedFiles: string[];
  mismatchedFiles: string[];
  missingFiles: string[];
  unexpectedFiles?: string[];
}

export interface BackupRestorePreview {
  backupId: string;
  valid: boolean;
  createdAt: string;
  triggerType: "MANUAL" | "PRE_RESTORE";
  expectedConfirmToken: string;
  secretsExcluded: boolean;
  fileDiffs: Array<{
    filename: string;
    snapshotCount: number;
    liveCount: number;
    deltaCount: number;
    snapshotSha256: string;
    liveSha256: string | null;
    changed: boolean;
    summary: string;
  }>;
  warnings: string[];
}

export interface AdminOverviewPayload {
  health: SystemHealthSnapshot;
  rbac: {
    users: ManagedUserRecord[];
    counts: {
      total: number;
      active: number;
      suspended: number;
      preAssigned: number;
      byRole: Record<"ADMIN" | "SOC_ANALYST" | "SECURITY_VIEWER", number>;
    };
  };
  backups: BackupManifest[];
  audit: {
    entries: Array<{
      id: string;
      timestamp: string;
      actor: string;
      actorRole?: string;
      service: string;
      action: string;
      severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
      targetId?: string;
      requestId?: string;
      summary: string;
      metadata?: Record<string, unknown>;
    }>;
    total: number;
    nextCursor: number | null;
    status: any;
  };
  requestErrors: {
    entries: RecordedRequestError[];
    total: number;
    nextCursor: number | null;
  };
}



