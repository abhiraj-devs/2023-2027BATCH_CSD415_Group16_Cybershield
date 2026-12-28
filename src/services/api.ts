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
  WebhookDeliveryLogEntry,
} from "../types";
import {
  persistScanRecordToFirestore,
  deleteScanRecordFromFirestore,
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
  patch: { status?: AlertLifecycleStatus; note?: string }
): Promise<{ alert: SecurityAlert; counts: AlertCounts }> {
  const headers = await getAuthHeaders();
  return safeFetchJson<{ alert: SecurityAlert; counts: AlertCounts }>(
    `/api/alerts/${encodeURIComponent(id)}`,
    {
      method: "PATCH",
      headers,
      body: JSON.stringify(patch),
      invalidatePrefixes: ["/api/alerts", "/api/dashboard"],
    }
  );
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
  const headers: Record<string, string> = {};
  if (userEmail) headers["X-User-Email"] = userEmail;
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
  return safeFetchJson<any>(`/api/network/anomalies/${encodeURIComponent(id)}/acknowledge`, {
    method: "POST",
    headers: { "X-User-Email": userEmail },
    body: JSON.stringify({ userEmail }),
    invalidatePrefixes: ["/api/network", "/api/alerts", "/api/dashboard"],
  });
}

export async function updateNetworkThresholds(
  thresholds: { egressCapMbps?: number; stdDevMultiplier?: number; watchedPorts?: number[] },
  userEmail: string
): Promise<any> {
  return safeFetchJson<any>("/api/network/thresholds", {
    method: "PATCH",
    headers: { "X-User-Email": userEmail },
    body: JSON.stringify({ ...thresholds, userEmail }),
    invalidatePrefixes: ["/api/network"],
  });
}

export async function toggleNetworkDemoMode(
  enabled: boolean,
  userEmail: string
): Promise<{ demoMode: boolean; snapshot?: any }> {
  return safeFetchJson<{ demoMode: boolean; snapshot?: any }>("/api/network/demo-mode", {
    method: "POST",
    headers: { "X-User-Email": userEmail },
    body: JSON.stringify({ enabled, userEmail }),
    invalidatePrefixes: ["/api/network"],
  });
}

export async function reportNetworkIoc(ip: string, reason: string, userEmail: string): Promise<any> {
  return safeFetchJson<any>("/api/network/report-ioc", {
    method: "POST",
    headers: { "X-User-Email": userEmail },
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
  return safeFetchJson<ThreatItem[]>("/api/threat-intel/refresh", { method: "POST" });
}

export async function getVirusTotalStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/threat-intel/virustotal-status", { signal });
}

export async function fetchThreatSourcesStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/threat-intelligence/sources-status", { signal });
}

// Phishing Detection
export async function analyzePhishingUrl(url: string, userEmail?: string): Promise<PhishingScan> {
  const result = await safeFetchJson<PhishingScan>("/api/phishing/analyze", {
    method: "POST",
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
  return safeFetchJson<PhishingScan[]>(`/api/phishing/history${query}`, { signal });
}

export async function deletePhishingScan(id: string, email: string): Promise<any> {
  const res = await safeFetchJson<any>(`/api/phishing/history/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
  });
  void deleteScanRecordFromFirestore(id).catch(() => {});
  return res;
}

export async function clearPhishingHistory(email: string): Promise<any> {
  return safeFetchJson<any>(`/api/phishing/history?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
  });
}

export async function fetchPhishGuardStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson<any>("/api/phishing/engine-status", { signal, ttlMs: 60_000 });
}

export async function fetchCrowdsourcedThreats(signal?: AbortSignal): Promise<CrowdsourcedThreat[]> {
  return safeFetchJson<CrowdsourcedThreat[]>("/api/phishing/crowdsourced", { signal });
}

export async function verifyCrowdsourcedThreat(id: string): Promise<any> {
  return safeFetchJson<any>(`/api/phishing/crowdsourced/${encodeURIComponent(id)}/verify`, { method: "POST" });
}

export async function discardCrowdsourcedThreat(id: string): Promise<any> {
  return safeFetchJson<any>(`/api/phishing/crowdsourced/${encodeURIComponent(id)}/discard`, { method: "POST" });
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
  const headers: Record<string, string> = {};
  if (userEmail) headers["X-User-Email"] = userEmail;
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

export async function fetchMalwareScans(email: string, limit = 50, signal?: AbortSignal): Promise<MalwareScan[]> {
  const query = `?limit=${encodeURIComponent(String(limit))}&userEmail=${encodeURIComponent(email)}`;
  return safeFetchJson<MalwareScan[]>(`/api/malware/scans${query}`, {
    headers: { "X-User-Email": email },
    signal,
    ttlMs: 15_000,
  });
}

export async function deleteMalwareScanById(id: string, email: string): Promise<any> {
  const res = await safeFetchJson<any>(`/api/malware/scans/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers: { "X-User-Email": email },
    invalidatePrefixes: ["/api/malware/scans", "/api/malware/history", "/api/dashboard"],
  });
  void deleteScanRecordFromFirestore(id).catch(() => {});
  return res;
}

export async function clearMalwareScans(email: string): Promise<any> {
  return safeFetchJson<any>(`/api/malware/scans?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
    headers: { "X-User-Email": email },
    invalidatePrefixes: ["/api/malware/scans", "/api/malware/history", "/api/dashboard"],
  });
}

export async function reportMalwareIoc(
  payload: { hash: string; threatName?: string; reason?: string; severity?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" },
  email: string
): Promise<{ hash: string; hashType: string; alreadyExists: boolean }> {
  return safeFetchJson<{ hash: string; hashType: string; alreadyExists: boolean }>("/api/malware/report-ioc", {
    method: "POST",
    headers: { "X-User-Email": email },
    body: JSON.stringify({ ...payload, userEmail: email }),
    invalidatePrefixes: ["/api/threat-intel"],
  });
}

export async function escalateMalwareAlert(
  payload: { hash: string; fileName?: string; verdict?: string; note?: string },
  email: string
): Promise<SecurityAlert> {
  return safeFetchJson<SecurityAlert>("/api/malware/escalate-alert", {
    method: "POST",
    headers: { "X-User-Email": email },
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
  return safeFetchJson<MalwareScan>("/api/malware/scan", {
    method: "POST",
    body: JSON.stringify({ filename, sha256, fileContent, userEmail }),
  });
}

export async function fetchMalwareHistory(email?: string, signal?: AbortSignal): Promise<MalwareScan[]> {
  const query = email ? `?userEmail=${encodeURIComponent(email)}` : "";
  return safeFetchJson<MalwareScan[]>(`/api/malware/history${query}`, { signal });
}

export async function deleteMalwareScan(id: string, email: string): Promise<any> {
  return safeFetchJson<any>(`/api/malware/history/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
  });
}

export async function clearMalwareHistory(email: string): Promise<any> {
  return safeFetchJson<any>(`/api/malware/history?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
  });
}

// Vulnerability Scanner
export async function runVulnerabilityScan(): Promise<VulnerabilityAsset[]> {
  return safeFetchJson<VulnerabilityAsset[]>("/api/vulnerability/scan", { method: "POST" });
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
  return safeFetchJson<QuickScanResult>("/api/quick-scan", {
    method: "POST",
    body: JSON.stringify({ query, typeHint, userEmail }),
  });
}

// Clear History & Cache
export async function clearAllHistory(userEmail?: string): Promise<any> {
  const query = userEmail ? `?userEmail=${encodeURIComponent(userEmail)}` : "";
  return safeFetchJson<any>(`/api/history${query}`, { method: "DELETE" });
}

// Email Phishing Analyzer
export async function analyzeEmailApi(rawEmail: string, filename: string, userEmail?: string): Promise<import("../types").EmailAnalysisResult> {
  const result = await safeFetchJson<import("../types").EmailAnalysisResult>("/api/email/analyze", {
    method: "POST",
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
  const query = userEmail ? `?userEmail=${encodeURIComponent(userEmail)}` : "";
  return safeFetchJson<import("../types").EmailAnalysisResult[]>(`/api/email/history${query}`, { signal });
}

export async function deleteEmailScan(id: string, email: string): Promise<any> {
  const res = await safeFetchJson<any>(`/api/email/history/${encodeURIComponent(id)}?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
  });
  void deleteScanRecordFromFirestore(id).catch(() => {});
  return res;
}

export async function clearEmailHistory(email: string): Promise<any> {
  return safeFetchJson<any>(`/api/email/history?userEmail=${encodeURIComponent(email)}`, {
    method: "DELETE",
  });
}

// AI Triage Explanation for SOC Alerts
export async function explainAlertWithAI(alertId: string): Promise<{
  text: string;
  source: "GEMINI" | "DETERMINISTIC_FALLBACK";
  model: string;
  generatedAt: string;
}> {
  return safeFetchJson(`/api/alerts/${encodeURIComponent(alertId)}/explain`, {
    method: "POST",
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
  summary: string;
}

export async function fetchAuditLogs(
  options: { limit?: number; service?: string; q?: string } = {},
  signal?: AbortSignal
): Promise<{ entries: AuditLogEntryDto[]; scope: "global" | "user"; status: any }> {
  const params = new URLSearchParams();
  if (options.limit) params.set("limit", String(options.limit));
  if (options.service && options.service !== "ALL") params.set("service", options.service);
  if (options.q?.trim()) params.set("q", options.q.trim());
  const qs = params.toString();
  return safeFetchJson(`/api/alerts/audit-logs${qs ? `?${qs}` : ""}`, { signal });
}

export async function fetchServicesStatus(signal?: AbortSignal): Promise<any> {
  return safeFetchJson("/api/services/status", { signal, ttlMs: 15_000 });
}

// Automated Live Feed Ingestion Pipeline
export async function fetchPipelineStatus(signal?: AbortSignal): Promise<import("../types").PipelineStatus> {
  return safeFetchJson<import("../types").PipelineStatus>("/api/threat-intelligence/pipeline-status", { signal });
}

export async function runPipelineNow(): Promise<{ addedCount: number; items: ThreatItem[]; status: import("../types").PipelineStatus }> {
  return safeFetchJson<{ addedCount: number; items: ThreatItem[]; status: import("../types").PipelineStatus }>(
    "/api/threat-intelligence/pipeline/run",
    { method: "POST" }
  );
}

export async function updatePipelineConfig(config: { enabled?: boolean; intervalMinutes?: number }): Promise<import("../types").PipelineStatus> {
  return safeFetchJson<import("../types").PipelineStatus>("/api/threat-intelligence/pipeline/config", {
    method: "POST",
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
