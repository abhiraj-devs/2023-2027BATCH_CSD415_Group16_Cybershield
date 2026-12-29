import {
  DashboardSummary,
  SecurityAlert,
  NetworkEvent,
  ThreatItem,
  PhishingScan,
  MalwareScan,
  VulnerabilityAsset,
  CrowdsourcedThreat,
  QuickScanResult,
  AlertCounts,
  AlertIntegrationConfig,
  AlertLifecycleStatus,
  AlertSeverityLevel,
  WebhookDeliveryLogEntry,
  RbacRole,
  ManagedUserRecord,
  MlDashboardPayload,
  MlEvaluationReport,
  FeatureConsistencyReport,
  ModelDriftReport,
  SystemHealthSnapshot,
  BackupManifest,
  BackupVerificationResult,
  EvidenceRefType,
  IncidentTimelineEntry,
  FalsePositiveReport,
  FalsePositiveReviewStatus,
  DetailedPhishingClassification,
} from "../types";
import {
  persistScanRecordToFirestore,
  deleteScanRecordFromFirestore,
  persistIncidentTimelineToFirestore,
} from "./firestorePersistence";
import { apiClient, ApiRequestOptions } from "./apiClient";
import { auth } from "./firebase";

export { apiClient, ApiError } from "./apiClient";
export type { ApiClientResult, CooldownState } from "./apiClient";

async function getAuthHeaders(extra?: Record<string, string>): Promise<Record<string, string>> {
  const headers: Record<string, string> = { ...(extra || {}) };
  try {
    const currentUser = auth.currentUser;
    if (currentUser) {
      const token = await currentUser.getIdToken();
      if (token) headers["Authorization"] = `Bearer ${token}`;
      if (currentUser.email && !headers["X-User-Email"]) {
        headers["X-User-Email"] = currentUser.email;
      }
    }
  } catch {
    // Guest / unauthenticated fallback
  }
  return headers;
}

export function invalidateApiCache(prefix?: string): void {
  apiClient.invalidate(prefix);
}

async function safeFetchJson<T>(url: string, options?: ApiRequestOptions): Promise<T> {
  return apiClient.request<T>(url, options);
}

export const SCANS_UPDATED_EVENT = "cybershield-scans-updated";

export function notifyScansUpdated(): void {
  apiClient.invalidate("/api/dashboard");
  apiClient.invalidate("/api/phishing/history");
  apiClient.invalidate("/api/malware/history");
  apiClient.invalidate("/api/email/history");
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(SCANS_UPDATED_EVENT));
  }
}

export interface DashboardSyncPayload {
  summary: DashboardSummary;
  alerts: SecurityAlert[];
  networkEvents: NetworkEvent[];
  threatIntel: ThreatItem[];
  phishingScans: PhishingScan[];
  malwareScans: MalwareScan[];
  emailScans: import("../types").EmailAnalysisResult[];
}

// Unified single-request Dashboard Sync
export async function fetchDashboardSync(
  userEmail?: string,
  bypassCache = false,
  signal?: AbortSignal
): Promise<DashboardSyncPayload> {
  const query = userEmail ? `?userEmail=${encodeURIComponent(userEmail)}` : "";
  const data = await safeFetchJson<DashboardSyncPayload>(`/api/dashboard/sync${query}`, {
    bypassCache,
    ttlMs: 25_000,
    signal,
  });

  if (data && typeof data === "object") {
    apiClient.primeCache(`/api/dashboard/summary${query}`, data.summary, 25_000);
    apiClient.primeCache("/api/alerts", data.alerts, 25_000);
    apiClient.primeCache("/api/network/events", data.networkEvents, 25_000);
    apiClient.primeCache("/api/threat-intel", data.threatIntel, 25_000);
    if (userEmail) {
      apiClient.primeCache(`/api/phishing/history${query}`, data.phishingScans, 25_000);
      apiClient.primeCache(`/api/malware/history${query}`, data.malwareScans, 25_000);
      apiClient.primeCache(`/api/email/history${query}`, data.emailScans, 25_000);
    }
  }

  return data;
}

// Dashboard
export async function fetchDashboardSummary(userEmail?: string, signal?: AbortSignal): Promise<DashboardSummary> {
  const query = userEmail ? `?userEmail=${encodeURIComponent(userEmail)}` : "";
  return safeFetchJson<DashboardSummary>(`/api/dashboard/summary${query}`, { signal });
}

// Alerts & Incident Lifecycle
export interface AlertsWorkspaceResponse {
  alerts: SecurityAlert[];
  counts: AlertCounts;
  lastUpdated: string;
}

export async function fetchAlerts(signal?: AbortSignal): Promise<SecurityAlert[]> {
  const headers = await getAuthHeaders();
  const res = await safeFetchJson<SecurityAlert[] | AlertsWorkspaceResponse>("/api/alerts", {
    headers,
    signal,
  });
  return Array.isArray(res) ? res : Array.isArray(res?.alerts) ? res.alerts : [];
}

export async function fetchAlertsWorkspace(
  params: {
    status?: string;
    severity?: string;
    source?: string;
    q?: string;
    limit?: number;
    bypassCache?: boolean;
  } = {},
  signal?: AbortSignal
): Promise<AlertsWorkspaceResponse> {
  const qs = new URLSearchParams();
  if (params.status && params.status !== "ALL") qs.set("status", params.status);
  if (params.severity && params.severity !== "ALL") qs.set("severity", params.severity);
  if (params.source && params.source !== "ALL") qs.set("source", params.source);
  if (params.q && params.q.trim()) qs.set("q", params.q.trim());
  qs.set("limit", String(params.limit ?? 100));
  const headers = await getAuthHeaders();
  return safeFetchJson<AlertsWorkspaceResponse>(`/api/alerts?${qs.toString()}`, {
    headers,
    bypassCache: params.bypassCache,
    ttlMs: 12_000,
    signal,
  });
}

export async function acknowledgeAlert(id: string): Promise<SecurityAlert> {
  const headers = await getAuthHeaders();
  return safeFetchJson<SecurityAlert>(`/api/alerts/${encodeURIComponent(id)}/acknowledge`, {
    method: "POST",
    headers,
    invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
  });
}

export async function updateAlertLifecycle(
  id: string,
  patch: {
    status?: AlertLifecycleStatus;
    severity?: AlertSeverityLevel;
    resolutionReason?: string;
    assignee?: string;
    note?: string;
  }
): Promise<{ alert: SecurityAlert; counts: AlertCounts }> {
  const headers = await getAuthHeaders();
  const res = await safeFetchJson<{ alert: SecurityAlert; counts: AlertCounts }>(
    `/api/alerts/${encodeURIComponent(id)}`,
    {
      method: "PATCH",
      headers,
      body: JSON.stringify(patch),
      invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
    }
  );
  if (res?.alert) {
    const timeline = res.alert.timeline || [];
    const lastEntry = timeline[timeline.length - 1];
    void persistIncidentTimelineToFirestore({
      alertId: res.alert.id,
      assignee: res.alert.assignee,
      status: res.alert.status || "NEW",
      severity: String(res.alert.severity || "LOW"),
      entryCount: timeline.length,
      lastEventSummary: lastEntry?.summary || `Status updated to ${res.alert.status || "NEW"}`,
      updatedAt: res.alert.updatedAt,
    }).catch(() => {});
  }
  return res;
}

export async function assignAlertAnalyst(
  id: string,
  assignee: string
): Promise<{ alert: SecurityAlert; counts: AlertCounts }> {
  const headers = await getAuthHeaders();
  const res = await safeFetchJson<{ alert: SecurityAlert; counts: AlertCounts }>(
    `/api/alerts/${encodeURIComponent(id)}/assign`,
    {
      method: "PATCH",
      headers,
      body: JSON.stringify({ assignee }),
      invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
    }
  );
  if (res?.alert) {
    const timeline = res.alert.timeline || [];
    const lastEntry = timeline[timeline.length - 1];
    void persistIncidentTimelineToFirestore({
      alertId: res.alert.id,
      assignee: res.alert.assignee,
      status: res.alert.status || "NEW",
      severity: String(res.alert.severity || "LOW"),
      entryCount: timeline.length,
      lastEventSummary: lastEntry?.summary || `Assigned to ${assignee}`,
      updatedAt: res.alert.updatedAt,
    }).catch(() => {});
  }
  return res;
}

export async function addAlertEvidence(
  id: string,
  evidence: { type: EvidenceRefType; value: string; note?: string }
): Promise<{ alert: SecurityAlert; counts: AlertCounts }> {
  const headers = await getAuthHeaders();
  const res = await safeFetchJson<{ alert: SecurityAlert; counts: AlertCounts }>(
    `/api/alerts/${encodeURIComponent(id)}/evidence`,
    {
      method: "POST",
      headers,
      body: JSON.stringify(evidence),
      invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
    }
  );
  if (res?.alert) {
    const timeline = res.alert.timeline || [];
    const lastEntry = timeline[timeline.length - 1];
    void persistIncidentTimelineToFirestore({
      alertId: res.alert.id,
      assignee: res.alert.assignee,
      status: res.alert.status || "NEW",
      severity: String(res.alert.severity || "LOW"),
      entryCount: timeline.length,
      lastEventSummary: lastEntry?.summary || `Added ${evidence.type} evidence`,
      updatedAt: res.alert.updatedAt,
    }).catch(() => {});
  }
  return res;
}

export async function fetchAlertTimeline(id: string, signal?: AbortSignal): Promise<IncidentTimelineEntry[]> {
  const headers = await getAuthHeaders();
  return safeFetchJson<IncidentTimelineEntry[]>(`/api/alerts/${encodeURIComponent(id)}/timeline`, {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function bulkAcknowledgeAlerts(
  ids: string[]
): Promise<{ updatedCount: number; updatedIds: string[]; counts: AlertCounts }> {
  const headers = await getAuthHeaders();
  return safeFetchJson<{ updatedCount: number; updatedIds: string[]; counts: AlertCounts }>(
    "/api/alerts/bulk-acknowledge",
    {
      method: "POST",
      headers,
      body: JSON.stringify({ ids }),
      invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
    }
  );
}

export async function deleteAlertById(id: string): Promise<{ id: string; counts: AlertCounts }> {
  const headers = await getAuthHeaders();
  return safeFetchJson<{ id: string; counts: AlertCounts }>(
    `/api/alerts/${encodeURIComponent(id)}`,
    {
      method: "DELETE",
      headers,
      invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
    }
  );
}

// Network Telemetry
export async function fetchNetworkEvents(signal?: AbortSignal): Promise<NetworkEvent[]> {
  return safeFetchJson<NetworkEvent[]>("/api/network/events", { signal });
}

export async function fetchNetworkSummary(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/network/summary", { signal });
}

export async function fetchNetworkTelemetry(
  windowRange: "5m" | "15m" | "1h" = "15m",
  endpointId = "all",
  userEmail?: string,
  bypassCache = false,
  signal?: AbortSignal
): Promise<any> {
  const params = new URLSearchParams({ window: windowRange, endpointId });
  const headers = await getAuthHeaders(userEmail ? { "X-User-Email": userEmail } : undefined);
  return safeFetchJson<any>(`/api/network/telemetry?${params.toString()}`, {
    headers,
    bypassCache,
    ttlMs: 10_000,
    signal,
  });
}

export async function recordSpeedTestResult(payload: {
  provider: "local" | "cloudflare";
  downloadMbps: number;
  uploadMbps: number;
  peakDownloadMbps?: number;
  peakUploadMbps?: number;
  pingMs: number;
  jitterMs: number;
}): Promise<any> {
  return safeFetchJson<any>("/api/network/speedtest/record", {
    method: "POST",
    body: JSON.stringify(payload),
    invalidatePrefixes: ["/api/network"],
  });
}

export async function acknowledgeNetworkAnomaly(id: string, userEmail: string): Promise<any> {
  const headers = await getAuthHeaders({ "X-User-Email": userEmail });
  return safeFetchJson<any>(`/api/network/anomalies/${encodeURIComponent(id)}/acknowledge`, {
    method: "POST",
    headers,
    body: JSON.stringify({ userEmail }),
    invalidatePrefixes: ["/api/network", "/api/alerts", "/api/dashboard"],
  });
}

export async function updateNetworkThresholds(
  thresholds: { egressCapMbps?: number; stdDevMultiplier?: number; watchedPorts?: number[] },
  userEmail: string
): Promise<any> {
  const headers = await getAuthHeaders({ "X-User-Email": userEmail });
  return safeFetchJson<any>("/api/network/thresholds", {
    method: "PATCH",
    headers,
    body: JSON.stringify({ ...thresholds, userEmail }),
    invalidatePrefixes: ["/api/network"],
  });
}

export async function toggleNetworkDemoMode(
  enabled: boolean,
  userEmail: string
): Promise<{ demoMode: boolean; snapshot?: any }> {
  const headers = await getAuthHeaders({ "X-User-Email": userEmail });
  return safeFetchJson<{ demoMode: boolean; snapshot?: any }>("/api/network/demo-mode", {
    method: "POST",
    headers,
    body: JSON.stringify({ enabled, userEmail }),
    invalidatePrefixes: ["/api/network"],
  });
}

export async function reportNetworkIoc(ip: string, reason: string, userEmail: string): Promise<any> {
  const headers = await getAuthHeaders({ "X-User-Email": userEmail });
  return safeFetchJson<any>("/api/network/report-ioc", {
    method: "POST",
    headers,
    body: JSON.stringify({ ip, reason, userEmail }),
    invalidatePrefixes: ["/api/threat-intel", "/api/network"],
  });
}

export { runRealSpeedTest } from "./speedTest";
export type { SpeedTestPhase, SpeedTestProgress, SpeedTestResult, SpeedTestSample } from "./speedTest";

// Threat Intel
export async function fetchThreatIntel(signal?: AbortSignal, bypassCache = false): Promise<ThreatItem[]> {
  return safeFetchJson<ThreatItem[]>("/api/threat-intel", { signal, bypassCache });
}

export async function refreshThreatIntel(): Promise<ThreatItem[]> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ThreatItem[]>("/api/threat-intel/refresh", { method: "POST", headers });
}

export async function getVirusTotalStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/threat-intel/virustotal-status", { signal });
}

export async function fetchThreatSourcesStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/threat-intelligence/sources-status", { signal });
}

// Phishing Detection
export async function analyzePhishingUrl(url: string, userEmail?: string): Promise<PhishingScan> {
  const headers = await getAuthHeaders();
  const result = await safeFetchJson<PhishingScan>("/api/phishing/analyze", {
    method: "POST",
    headers,
    body: JSON.stringify({ url, userEmail }),
  });
  if (result?.id && userEmail) {
    void persistScanRecordToFirestore({
      id: result.id,
      kind: "phishing",
      target: result.url || url,
      verdict: result.classification,
      riskScore: result.riskScore,
      summary: result.aiExplanation || "",
      aiSource: "LOCAL_ML",
      createdAt: result.scannedAt,
    }).catch(() => {});
  }
  return result;
}

export async function fetchPhishingHistory(email?: string, signal?: AbortSignal): Promise<PhishingScan[]> {
  const query = email ? `?userEmail=${encodeURIComponent(email)}` : "";
  const headers = await getAuthHeaders();
  return safeFetchJson<PhishingScan[]>(`/api/phishing/history${query}`, { headers, signal });
}

export async function deletePhishingScan(id: string, email: string): Promise<any> {
  const headers = await getAuthHeaders();
  const res = await safeFetchJson<any>(`/api/phishing/history/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
  });
  void deleteScanRecordFromFirestore(id).catch(() => {});
  return res;
}

export async function clearPhishingHistory(email: string): Promise<any> {
  const headers = await getAuthHeaders();
  return safeFetchJson<any>(`/api/phishing/history?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
  });
}

export async function fetchPhishGuardStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/phishing/engine-status", { signal, ttlMs: 60_000 });
}

export async function fetchCrowdsourcedThreats(signal?: AbortSignal): Promise<CrowdsourcedThreat[]> {
  return safeFetchJson<CrowdsourcedThreat[]>("/api/phishing/crowdsourced", { signal });
}

export async function verifyCrowdsourcedThreat(id: string): Promise<any> {
  const headers = await getAuthHeaders();
  return safeFetchJson<any>(`/api/phishing/crowdsourced/${encodeURIComponent(id)}/verify`, { method: "POST", headers });
}

export async function discardCrowdsourcedThreat(id: string): Promise<any> {
  const headers = await getAuthHeaders();
  return safeFetchJson<any>(`/api/phishing/crowdsourced/${encodeURIComponent(id)}/discard`, { method: "POST", headers });
}

// Quarantined False-Positive Workflow
export async function submitFalsePositiveReport(payload: {
  scanId?: string;
  url: string;
  reportedClassification?: string;
  detailedClassification?: DetailedPhishingClassification;
  combinedScore?: number;
  reason: string;
  engineComparison?: Partial<FalsePositiveReport["engineComparison"]>;
}): Promise<FalsePositiveReport> {
  const headers = await getAuthHeaders();
  return safeFetchJson<FalsePositiveReport>("/api/phishing/false-positives", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    invalidatePrefixes: ["/api/phishing/false-positives"],
  });
}

export async function fetchFalsePositiveReports(
  status?: string,
  signal?: AbortSignal
): Promise<{
  reports: FalsePositiveReport[];
  stats: {
    total: number;
    pending: number;
    confirmed: number;
    rejected: number;
    needsEvidence: number;
    quarantinedFromAutoTraining: boolean;
  };
}> {
  const headers = await getAuthHeaders();
  const qs = status && status !== "ALL" ? `?status=${encodeURIComponent(status)}` : "";
  return safeFetchJson(`/api/phishing/false-positives${qs}`, {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function reviewFalsePositiveReport(
  id: string,
  status: Exclude<FalsePositiveReviewStatus, "PENDING_REVIEW">,
  analystDecisionNote?: string
): Promise<FalsePositiveReport> {
  const headers = await getAuthHeaders();
  return safeFetchJson<FalsePositiveReport>(`/api/phishing/false-positives/${encodeURIComponent(id)}/review`, {
    method: "PATCH",
    headers,
    body: JSON.stringify({ status, analystDecisionNote }),
    invalidatePrefixes: ["/api/phishing/false-positives"],
  });
}

export interface MalwareServiceStatus {
  vtConfigured: boolean;
  malwareBazaarConfigured: boolean;
  quota: import("../types").MalwareQuotaInfo;
  cacheSize: number;
  maxCacheEntries: number;
  cooldownActive: boolean;
  cooldownSec: number;
  zeroUploadMode: boolean;
  recentAuditCount: number;
}

export async function fetchMalwareServiceStatus(signal?: AbortSignal): Promise<MalwareServiceStatus> {
  return safeFetchJson<MalwareServiceStatus>("/api/malware/status", { signal, ttlMs: 15_000 });
}

export async function analyzeMalwarePayload(
  payload: {
    hashes: { sha256?: string; sha1?: string; md5?: string; primary?: string };
    fileName?: string;
    fileSize?: number;
    source: "FILE" | "HASH";
    staticAnalysis?: import("../types").StaticForensicsResult | null;
    bypassCache?: boolean;
  },
  userEmail?: string
): Promise<MalwareScan> {
  const headers = await getAuthHeaders(userEmail ? { "X-User-Email": userEmail } : undefined);
  const result = await safeFetchJson<MalwareScan>("/api/malware/analyze", {
    method: "POST",
    headers,
    body: JSON.stringify({ ...payload, userEmail }),
    invalidatePrefixes: userEmail ? ["/api/malware/scans", "/api/malware/history", "/api/dashboard"] : ["/api/malware/status"],
  });
  if (result?.id && userEmail) {
    void persistScanRecordToFirestore({
      id: result.id,
      kind: "malware",
      target: result.filename || payload.fileName || payload.hashes.primary || "malware_sample",
      verdict: result.malicious ? "MALICIOUS" : result.verdict || "SAFE",
      riskScore: result.totalEngines ? Math.round((result.detectionCount / result.totalEngines) * 100) : result.malicious ? 90 : 0,
      summary: result.aiSummary || result.threatName || "",
      aiSource: result.aiSource || "NONE",
      createdAt: result.scannedAt,
    }).catch(() => {});
  }
  return result;
}

export async function uploadMalwareSampleForSandbox(payload: {
  filename: string;
  mimeType: string;
  fileBase64: string;
}): Promise<MalwareScan> {
  const headers = await getAuthHeaders();
  const result = await safeFetchJson<MalwareScan>("/api/malware/upload", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    invalidatePrefixes: ["/api/malware/scans", "/api/malware/history", "/api/dashboard"],
  });
  if (result?.id && auth.currentUser?.email) {
    void persistScanRecordToFirestore({
      id: result.id,
      kind: "malware",
      target: result.filename || payload.filename,
      verdict: result.malicious ? "MALICIOUS" : result.verdict || "SAFE",
      riskScore: result.staticAnalysis?.heuristicRiskScore ?? (result.malicious ? 90 : 0),
      summary: result.aiSummary || result.threatName || "",
      aiSource: result.aiSource || "NONE",
      createdAt: result.scannedAt,
    }).catch(() => {});
  }
  return result;
}

export async function fetchMalwareScans(email: string, limit = 50, signal?: AbortSignal): Promise<MalwareScan[]> {
  const query = `?limit=${encodeURIComponent(String(limit))}&userEmail=${encodeURIComponent(email)}`;
  const headers = await getAuthHeaders({ "X-User-Email": email });
  return safeFetchJson<MalwareScan[]>(`/api/malware/scans${query}`, {
    headers,
    signal,
    ttlMs: 15_000,
  });
}

export async function deleteMalwareScanById(id: string, email: string): Promise<any> {
  const headers = await getAuthHeaders({ "X-User-Email": email });
  const res = await safeFetchJson<any>(`/api/malware/scans/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
    invalidatePrefixes: ["/api/malware/scans", "/api/malware/history", "/api/dashboard"],
  });
  void deleteScanRecordFromFirestore(id).catch(() => {});
  return res;
}

export async function clearMalwareScans(email: string): Promise<any> {
  const headers = await getAuthHeaders({ "X-User-Email": email });
  return safeFetchJson<any>(`/api/malware/scans?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
    invalidatePrefixes: ["/api/malware/scans", "/api/malware/history", "/api/dashboard"],
  });
}

export async function reportMalwareIoc(
  payload: { hash: string; threatName?: string; reason?: string; severity?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" },
  email: string
): Promise<{ hash: string; hashType: string; alreadyExists: boolean }> {
  const headers = await getAuthHeaders({ "X-User-Email": email });
  return safeFetchJson<{ hash: string; hashType: string; alreadyExists: boolean }>("/api/malware/report-ioc", {
    method: "POST",
    headers,
    body: JSON.stringify({ ...payload, userEmail: email }),
    invalidatePrefixes: ["/api/threat-intel"],
  });
}

export async function escalateMalwareAlert(
  payload: { hash: string; fileName?: string; verdict?: string; note?: string },
  email: string
): Promise<SecurityAlert> {
  const headers = await getAuthHeaders({ "X-User-Email": email });
  return safeFetchJson<SecurityAlert>("/api/malware/escalate-alert", {
    method: "POST",
    headers,
    body: JSON.stringify({ ...payload, userEmail: email }),
    invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
  });
}

export async function scanMalwareFile(
  filename: string,
  sha256: string,
  fileContent?: string,
  userEmail?: string
): Promise<MalwareScan> {
  const headers = await getAuthHeaders();
  return safeFetchJson<MalwareScan>("/api/malware/scan", {
    method: "POST",
    headers,
    body: JSON.stringify({ filename, sha256, fileContent, userEmail }),
  });
}

export async function fetchMalwareHistory(email?: string, signal?: AbortSignal): Promise<MalwareScan[]> {
  const query = email ? `?userEmail=${encodeURIComponent(email)}` : "";
  const headers = await getAuthHeaders();
  return safeFetchJson<MalwareScan[]>(`/api/malware/history${query}`, { headers, signal });
}

export async function deleteMalwareScan(id: string, email: string): Promise<any> {
  const headers = await getAuthHeaders();
  return safeFetchJson<any>(`/api/malware/history/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
  });
}

export async function clearMalwareHistory(email: string): Promise<any> {
  const headers = await getAuthHeaders();
  return safeFetchJson<any>(`/api/malware/history?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
  });
}

// Vulnerability Scanner
export async function runVulnerabilityScan(): Promise<VulnerabilityAsset[]> {
  const headers = await getAuthHeaders();
  return safeFetchJson<VulnerabilityAsset[]>("/api/vulnerability/scan", { method: "POST", headers });
}

// Settings & Webhooks (RBAC + Masked Secret Previews)
export async function fetchAlertIntegrations(
  signal?: AbortSignal,
  bypassCache = false
): Promise<AlertIntegrationConfig> {
  const headers = await getAuthHeaders();
  return safeFetchJson<AlertIntegrationConfig>("/api/alerts/integrations", {
    headers,
    signal,
    bypassCache,
    ttlMs: 15_000,
  });
}

export async function updateAlertIntegrations(patch: {
  alertThreshold?: string;
  discordWebhookUrl?: string;
  slackWebhookUrl?: string;
  clearDiscord?: boolean;
  clearSlack?: boolean;
  notificationsEnabled?: boolean;
}): Promise<AlertIntegrationConfig> {
  const headers = await getAuthHeaders();
  return safeFetchJson<AlertIntegrationConfig>("/api/alerts/integrations", {
    method: "PATCH",
    headers,
    body: JSON.stringify(patch),
    invalidatePrefixes: ["/api/alerts/integrations", "/api/settings"],
  });
}

export async function testAlertIntegration(
  channel: "discord" | "slack",
  webhookUrl?: string
): Promise<{
  ok: boolean;
  channel: "discord" | "slack";
  httpStatus: number | null;
  message: string;
  delivery: WebhookDeliveryLogEntry;
}> {
  const headers = await getAuthHeaders();
  return safeFetchJson("/api/alerts/integrations/test", {
    method: "POST",
    headers,
    body: JSON.stringify({ channel, webhookUrl }),
    invalidatePrefixes: ["/api/alerts/integrations"],
  });
}

export async function fetchSettings(signal?: AbortSignal): Promise<AlertIntegrationConfig> {
  return fetchAlertIntegrations(signal);
}

export async function updateSettings(settings: any): Promise<AlertIntegrationConfig> {
  return updateAlertIntegrations(settings);
}

export async function testWebhook(platform: "DISCORD" | "SLACK", webhookUrl: string): Promise<any> {
  return testAlertIntegration(platform === "SLACK" ? "slack" : "discord", webhookUrl);
}

// Authentication server endpoints
export async function registerWithServerApi(name: string, email: string, password: string): Promise<any> {
  return safeFetchJson<any>("/api/auth/register", {
    method: "POST",
    body: JSON.stringify({ name, email, password }),
    allowDuringCooldown: true,
  });
}

export async function loginWithServerApi(email: string, password: string): Promise<any> {
  return safeFetchJson<any>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
    allowDuringCooldown: true,
  });
}

export async function sendAuthOtp(
  email: string,
  purpose: string = "login"
): Promise<{ message: string; otpCode?: string; expiresInSeconds: number }> {
  return safeFetchJson<{ message: string; otpCode?: string; expiresInSeconds: number }>(
    "/api/auth/send-otp",
    {
      method: "POST",
      body: JSON.stringify({ email, purpose }),
      allowDuringCooldown: true,
    }
  );
}

export async function verifyAuthOtp(
  email: string,
  otpCode: string,
  purpose: string = "login"
): Promise<{ message: string; token?: string; user?: any; verified: boolean }> {
  return safeFetchJson<{ message: string; token?: string; user?: any; verified: boolean }>(
    "/api/auth/verify-otp",
    {
      method: "POST",
      body: JSON.stringify({ email, otpCode, purpose }),
      allowDuringCooldown: true,
    }
  );
}

export async function deleteAccountApi(email: string): Promise<any> {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), 8000);
  try {
    return await safeFetchJson<any>("/api/auth/delete-account", {
      method: "POST",
      body: JSON.stringify({ email }),
      signal: controller.signal,
      allowDuringCooldown: true,
    });
  } finally {
    window.clearTimeout(timeoutId);
  }
}

// Quick Scan
export async function runQuickScan(query: string, typeHint?: string, userEmail?: string): Promise<QuickScanResult> {
  const headers = await getAuthHeaders();
  return safeFetchJson<QuickScanResult>("/api/quick-scan", {
    method: "POST",
    headers,
    body: JSON.stringify({ query, typeHint, userEmail }),
  });
}

// Clear History & Cache
export async function clearAllHistory(userEmail?: string): Promise<any> {
  const headers = await getAuthHeaders();
  const query = userEmail ? `?userEmail=${encodeURIComponent(userEmail)}` : "";
  return safeFetchJson<any>(`/api/history${query}`, { method: "DELETE", headers });
}

// Email Phishing Analyzer
export async function analyzeEmailApi(rawEmail: string, filename: string, userEmail?: string): Promise<import("../types").EmailAnalysisResult> {
  const headers = await getAuthHeaders();
  const result = await safeFetchJson<import("../types").EmailAnalysisResult>("/api/email/analyze", {
    method: "POST",
    headers,
    body: JSON.stringify({ rawEmail, filename, userEmail }),
  });
  if (result?.id && userEmail) {
    void persistScanRecordToFirestore({
      id: result.id,
      kind: "email",
      target: result.headers?.subject || result.filename || filename,
      verdict: result.verdict,
      riskScore: result.riskScore,
      summary: result.aiExplanation || result.summary,
      aiSource: result.aiSource || "DETERMINISTIC_FALLBACK",
      createdAt: result.analyzedAt,
    }).catch(() => {});
  }
  return result;
}

export async function fetchEmailHistory(userEmail?: string, signal?: AbortSignal): Promise<import("../types").EmailAnalysisResult[]> {
  const headers = await getAuthHeaders();
  const query = userEmail ? `?userEmail=${encodeURIComponent(userEmail)}` : "";
  return safeFetchJson<import("../types").EmailAnalysisResult[]>(`/api/email/history${query}`, { headers, signal });
}

export async function deleteEmailScan(id: string, email: string): Promise<any> {
  const headers = await getAuthHeaders();
  const res = await safeFetchJson<any>(`/api/email/history/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
  });
  void deleteScanRecordFromFirestore(id).catch(() => {});
  return res;
}

export async function clearEmailHistory(email: string): Promise<any> {
  const headers = await getAuthHeaders();
  return safeFetchJson<any>(`/api/email/history?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers,
  });
}

// AI Triage Explanation for SOC Alerts
export async function explainAlertWithAI(alertId: string): Promise<{
  text: string;
  source: "GEMINI" | "DETERMINISTIC_FALLBACK";
  model: string;
  generatedAt: string;
}> {
  const headers = await getAuthHeaders();
  return safeFetchJson(`/api/alerts/${encodeURIComponent(alertId)}/explain`, {
    method: "POST",
    headers,
  });
}

// Persistent Unified Audit Log API
export interface AuditLogEntryDto {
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
}

export async function fetchAuditLogs(
  options: { limit?: number; service?: string; q?: string } = {},
  signal?: AbortSignal
): Promise<{ entries: AuditLogEntryDto[]; scope: "global" | "user"; status: any }> {
  const headers = await getAuthHeaders();
  const params = new URLSearchParams();
  if (options.limit) params.set("limit", String(options.limit));
  if (options.service && options.service !== "ALL") params.set("service", options.service);
  if (options.q?.trim()) params.set("q", options.q.trim());
  const qs = params.toString();
  return safeFetchJson(`/api/alerts/audit-logs${qs ? `?${qs}` : ""}`, { headers, signal });
}

export async function fetchServicesStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson("/api/services/status", { signal, ttlMs: 15_000 });
}

// Auth Session & RBAC Management
export async function fetchAuthSessionApi(): Promise<{
  authenticated: boolean;
  uid: string | null;
  email: string | null;
  rbacRole: RbacRole;
  isAdmin: boolean;
  isReadOnly: boolean;
}> {
  const headers = await getAuthHeaders();
  return safeFetchJson("/api/auth/session", {
    method: "POST",
    headers,
    allowDuringCooldown: true,
  });
}

export async function fetchAdminUsers(signal?: AbortSignal): Promise<ManagedUserRecord[]> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ManagedUserRecord[]>("/api/admin/users", {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function createManagedUser(payload: {
  email: string;
  displayName?: string;
  role: RbacRole;
}): Promise<ManagedUserRecord> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ManagedUserRecord>("/api/admin/users", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    invalidatePrefixes: ["/api/admin/users"],
  });
}

export async function assignAdminUserRole(
  uid: string,
  role: Exclude<RbacRole, "GUEST">
): Promise<ManagedUserRecord> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ManagedUserRecord>(`/api/admin/users/${encodeURIComponent(uid)}/role`, {
    method: "PATCH",
    headers,
    body: JSON.stringify({ role }),
    invalidatePrefixes: ["/api/admin/users"],
  });
}

// Admin-Only ML Validation & Drift Monitoring
export async function fetchMlDashboard(signal?: AbortSignal, bypassCache = false): Promise<MlDashboardPayload> {
  const headers = await getAuthHeaders();
  return safeFetchJson<MlDashboardPayload>("/api/ml/performance", {
    headers,
    signal,
    ttlMs: 60_000,
    bypassCache,
  });
}

export async function triggerMlEvaluation(): Promise<MlDashboardPayload> {
  const headers = await getAuthHeaders();
  return safeFetchJson<MlDashboardPayload>("/api/ml/reevaluate", {
    method: "POST",
    headers,
    invalidatePrefixes: ["/api/ml/performance", "/api/admin/ml"],
  });
}

export async function downloadMlExport(format: "json" | "csv" | "latex"): Promise<{ filename: string }> {
  const headers = await getAuthHeaders();
  const res = await fetch(`/api/ml/export?format=${encodeURIComponent(format)}`, {
    method: "GET",
    headers,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text || `Export failed (${res.status})`);
  }
  const contentDisposition = res.headers.get("content-disposition") || "";
  const match = contentDisposition.match(/filename="?([^"]+)"?/i);
  const fallbackName =
    format === "json"
      ? "cybershield-ml-eval-report.json"
      : format === "csv"
      ? "cybershield-ml-comparison.csv"
      : "cybershield-ml-summary.tex";
  const filename = match?.[1] || fallbackName;
  const blob = await res.blob();
  const blobUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
  return { filename };
}

export async function fetchMlFeatureConsistency(signal?: AbortSignal): Promise<FeatureConsistencyReport> {
  const headers = await getAuthHeaders();
  return safeFetchJson<FeatureConsistencyReport>("/api/admin/ml/consistency", {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function fetchMlDrift(signal?: AbortSignal): Promise<ModelDriftReport> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ModelDriftReport>("/api/admin/ml/drift", {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function fetchAdminOverview(
  signal?: AbortSignal,
  bypassCache = false
): Promise<import("../types").AdminOverviewPayload> {
  const headers = await getAuthHeaders();
  return safeFetchJson<import("../types").AdminOverviewPayload>("/api/admin/overview", {
    headers,
    signal,
    ttlMs: 15_000,
    bypassCache,
  });
}

export async function probeAdminHealth(target = "all"): Promise<SystemHealthSnapshot> {
  const headers = await getAuthHeaders();
  return safeFetchJson<SystemHealthSnapshot>("/api/admin/health/probe", {
    method: "POST",
    headers,
    body: JSON.stringify({ target }),
    invalidatePrefixes: ["/api/admin/overview", "/api/admin/system-health", "/api/admin/audit"],
  });
}

export async function preAssignRbacUser(payload: {
  email: string;
  displayName?: string;
  role: Exclude<RbacRole, "GUEST">;
  reason?: string;
}): Promise<ManagedUserRecord> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ManagedUserRecord>("/api/admin/rbac/users", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    invalidatePrefixes: ["/api/admin/overview", "/api/admin/rbac", "/api/admin/users", "/api/admin/audit"],
  });
}

export async function updateRbacUserAccess(
  identifier: string,
  payload: {
    role?: Exclude<RbacRole, "GUEST">;
    status?: "ACTIVE" | "SUSPENDED";
    reason?: string;
  }
): Promise<ManagedUserRecord> {
  const headers = await getAuthHeaders();
  return safeFetchJson<ManagedUserRecord>(`/api/admin/rbac/users/${encodeURIComponent(identifier)}`, {
    method: "PATCH",
    headers,
    body: JSON.stringify(payload),
    invalidatePrefixes: ["/api/admin/overview", "/api/admin/rbac", "/api/admin/users", "/api/admin/audit"],
  });
}

export async function fetchSystemHealth(signal?: AbortSignal): Promise<SystemHealthSnapshot> {
  const headers = await getAuthHeaders();
  return safeFetchJson<SystemHealthSnapshot>("/api/admin/system-health", {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function fetchAdminBackups(signal?: AbortSignal): Promise<BackupManifest[]> {
  const headers = await getAuthHeaders();
  return safeFetchJson<BackupManifest[]>("/api/admin/backups", {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function createAdminBackup(): Promise<BackupManifest> {
  const headers = await getAuthHeaders();
  return safeFetchJson<BackupManifest>("/api/admin/backups", {
    method: "POST",
    headers,
    invalidatePrefixes: ["/api/admin/overview", "/api/admin/backups", "/api/admin/audit"],
  });
}

export async function inspectAdminBackup(backupId: string): Promise<{
  manifest: BackupManifest;
  verification: BackupVerificationResult;
}> {
  const headers = await getAuthHeaders();
  return safeFetchJson(`/api/admin/backups/${encodeURIComponent(backupId)}`, {
    headers,
    bypassCache: true,
  });
}

export async function verifyAdminBackup(backupId: string): Promise<BackupVerificationResult> {
  const headers = await getAuthHeaders();
  return safeFetchJson<BackupVerificationResult>(`/api/admin/backups/${encodeURIComponent(backupId)}/verify`, {
    method: "POST",
    headers,
    invalidatePrefixes: ["/api/admin/overview", "/api/admin/audit"],
  });
}

export async function previewAdminBackupRestore(
  backupId: string
): Promise<import("../types").BackupRestorePreview> {
  const headers = await getAuthHeaders();
  return safeFetchJson<import("../types").BackupRestorePreview>(
    `/api/admin/backups/${encodeURIComponent(backupId)}/restore-preview`,
    { method: "POST", headers }
  );
}

export async function applyAdminBackupRestore(
  backupId: string,
  confirmToken: string
): Promise<{
  restoredBackupId: string;
  preRestoreBackupId: string;
  restoredFiles: string[];
  restoredAt: string;
}> {
  const headers = await getAuthHeaders();
  return safeFetchJson(`/api/admin/backups/${encodeURIComponent(backupId)}/restore`, {
    method: "POST",
    headers,
    body: JSON.stringify({ confirmToken }),
    invalidatePrefixes: ["/api/admin"],
  });
}

export async function deleteAdminBackup(backupId: string): Promise<{ deletedId: string }> {
  const headers = await getAuthHeaders();
  return safeFetchJson<{ deletedId: string }>(`/api/admin/backups/${encodeURIComponent(backupId)}`, {
    method: "DELETE",
    headers,
    invalidatePrefixes: ["/api/admin/overview", "/api/admin/backups", "/api/admin/audit"],
  });
}

export async function downloadAdminBackupZip(backupId: string): Promise<{ filename: string }> {
  const headers = await getAuthHeaders();
  const res = await fetch(`/api/admin/backups/${encodeURIComponent(backupId)}/download`, {
    method: "GET",
    headers,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text || `Backup download failed (${res.status})`);
  }
  const cd = res.headers.get("content-disposition") || "";
  const match = cd.match(/filename="?([^"]+)"?/i);
  const filename = match?.[1] || `${backupId}.zip`;
  const blob = await res.blob();
  const blobUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
  return { filename };
}

export async function fetchAdminAudit(
  options: {
    tab?: "all" | "audit" | "errors" | "rbac";
    q?: string;
    severity?: string;
    window?: "15m" | "1h" | "24h" | "7d" | "all";
    statusClass?: "all" | "4xx" | "5xx";
    limit?: number;
    cursor?: number;
  } = {},
  signal?: AbortSignal
): Promise<{
  tab: string;
  entries?: AuditLogEntryDto[];
  errors?: import("../types").RecordedRequestError[];
  total: number;
  nextCursor: number | null;
  telemetry?: import("../types").SystemHealthSnapshot["telemetry"];
}> {
  const headers = await getAuthHeaders();
  const params = new URLSearchParams();
  if (options.tab) params.set("tab", options.tab);
  if (options.q?.trim()) params.set("q", options.q.trim());
  if (options.severity && options.severity !== "ALL") params.set("severity", options.severity);
  if (options.window && options.window !== "all") params.set("window", options.window);
  if (options.statusClass && options.statusClass !== "all") params.set("statusClass", options.statusClass);
  if (options.limit) params.set("limit", String(options.limit));
  if (options.cursor) params.set("cursor", String(options.cursor));
  return safeFetchJson(`/api/admin/audit?${params.toString()}`, {
    headers,
    signal,
    bypassCache: true,
  });
}

export async function downloadAdminAuditExport(
  format: "csv" | "json",
  options: { q?: string; severity?: string; window?: string; tab?: string } = {}
): Promise<{ filename: string }> {
  const headers = await getAuthHeaders();
  const params = new URLSearchParams({ format });
  if (options.q?.trim()) params.set("q", options.q.trim());
  if (options.severity && options.severity !== "ALL") params.set("severity", options.severity);
  if (options.window && options.window !== "all") params.set("window", options.window);
  if (options.tab) params.set("tab", options.tab);

  const res = await fetch(`/api/admin/audit/export?${params.toString()}`, {
    method: "GET",
    headers,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text || `Audit export failed (${res.status})`);
  }
  const cd = res.headers.get("content-disposition") || "";
  const match = cd.match(/filename="?([^"]+)"?/i);
  const filename = match?.[1] || `cybershield-audit.${format}`;
  const blob = await res.blob();
  const blobUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
  return { filename };
}

// Automated Live Feed Ingestion Pipeline
export async function fetchPipelineStatus(signal?: AbortSignal): Promise<import("../types").PipelineStatus> {
  return safeFetchJson<import("../types").PipelineStatus>("/api/threat-intelligence/pipeline-status", { signal });
}

export async function runPipelineNow(): Promise<{ addedCount: number; items: ThreatItem[]; status: import("../types").PipelineStatus }> {
  const headers = await getAuthHeaders();
  return safeFetchJson<{ addedCount: number; items: ThreatItem[]; status: import("../types").PipelineStatus }>(
    "/api/threat-intelligence/pipeline/run",
    { method: "POST", headers }
  );
}

export async function updatePipelineConfig(config: { enabled?: boolean; intervalMinutes?: number }): Promise<import("../types").PipelineStatus> {
  const headers = await getAuthHeaders();
  return safeFetchJson<import("../types").PipelineStatus>("/api/threat-intelligence/pipeline/config", {
    method: "POST",
    headers,
    body: JSON.stringify(config),
    invalidatePrefixes: ["/api/threat-intelligence/pipeline-status"],
  });
}

// Browser Extension Helpers
export async function fetchExtensionFiles(browser: "chromium" | "firefox", signal?: AbortSignal): Promise<{
  browser: string;
  serverOrigin: string;
  files: import("../types").ExtensionFileEntry[];
}> {
  return safeFetchJson(`/api/extension/files?browser=${browser}`, { signal });
}

export async function checkExtensionUrl(url: string): Promise<import("../types").ExtensionCheckResult> {
  return safeFetchJson<import("../types").ExtensionCheckResult>("/api/extension/check-url", {
    method: "POST",
    body: JSON.stringify({ url }),
  });
}
