import type { ExtensionSettings, ScanVerdict } from "./types";
import { stripSensitiveQueryValues, normalizeUrl } from "./urlUtils";

const EXTENSION_VERSION = "1.0.0";
const DEFAULT_TIMEOUT_MS = 3000;

// In-flight deduplication keyed by normalized URL
const inFlightScans = new Map<string, Promise<ScanVerdict>>();

function buildHeaders(settings: ExtensionSettings, extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Extension-Version": EXTENSION_VERSION,
    ...extra,
  };
  if (settings.apiKey) {
    headers["X-Extension-Key"] = settings.apiKey;
  }
  return headers;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function testBackendConnection(
  settings: ExtensionSettings
): Promise<{ ok: boolean; status: string; latencyMs: number; message: string }> {
  const base = settings.apiBaseUrl.replace(/\/+$/, "");
  const t0 = Date.now();
  try {
    const resp = await fetchWithTimeout(`${base}/api/health`, {
      method: "GET",
      headers: buildHeaders(settings),
    }, 4000);
    const latencyMs = Date.now() - t0;
    if (!resp.ok) {
      return { ok: false, status: `HTTP ${resp.status}`, latencyMs, message: "Server responded with error status." };
    }
    return { ok: true, status: "ONLINE", latencyMs, message: `Connected to CyberShield AI (${latencyMs} ms)` };
  } catch (err: any) {
    return {
      ok: false,
      status: err?.name === "AbortError" ? "TIMEOUT" : "OFFLINE",
      latencyMs: Date.now() - t0,
      message: "Unable to reach CyberShield AI backend.",
    };
  }
}

export async function fetchBlocklist(
  settings: ExtensionSettings,
  etag?: string | null
): Promise<
  | { notModified: true }
  | { notModified: false; version: string; etag: string | null; domains: string[]; urls: string[] }
> {
  const base = settings.apiBaseUrl.replace(/\/+$/, "");
  const extra: Record<string, string> = {};
  if (etag) extra["If-None-Match"] = etag;

  const resp = await fetchWithTimeout(
    `${base}/api/threat-intel/blocklist`,
    { method: "GET", headers: buildHeaders(settings, extra) },
    5000
  );
  if (resp.status === 304) {
    return { notModified: true };
  }
  if (!resp.ok) {
    throw new Error(`Blocklist sync failed (HTTP ${resp.status})`);
  }
  const data = await resp.json();
  return {
    notModified: false,
    version: String(data.version || "v1"),
    etag: resp.headers.get("ETag") || (data.version ? `"${data.version}"` : null),
    domains: Array.isArray(data.domains) ? data.domains : [],
    urls: Array.isArray(data.urls) ? data.urls : [],
  };
}

export async function scanUrlWithBackend(
  rawUrl: string,
  settings: ExtensionSettings
): Promise<ScanVerdict> {
  const normalized = normalizeUrl(rawUrl) || rawUrl;
  const existing = inFlightScans.get(normalized);
  if (existing) return existing;

  const transmitUrl = settings.stripQueryParams ? stripSensitiveQueryValues(normalized) : normalized;
  const base = settings.apiBaseUrl.replace(/\/+$/, "");

  const task = (async (): Promise<ScanVerdict> => {
    let lastError: unknown;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const resp = await fetchWithTimeout(
          `${base}/api/extension/scan`,
          {
            method: "POST",
            headers: buildHeaders(settings),
            body: JSON.stringify({ url: transmitUrl }),
          },
          DEFAULT_TIMEOUT_MS
        );
        if (!resp.ok) {
          throw new Error(`Scan API HTTP ${resp.status}`);
        }
        const json = await resp.json();
        const d = json?.data;
        if (!d) throw new Error("Empty scan payload");

        const verdict: ScanVerdict = {
          id: String(d.id || `scan_${Date.now()}`),
          url: normalized,
          domain: String(d.domain || new URL(normalized).hostname.toLowerCase()),
          verdict:
            d.verdict === "CONFIRMED_PHISHING" || d.verdict === "SUSPICIOUS" || d.verdict === "VERIFIED_SAFE"
              ? d.verdict
              : d.classification === "PHISHING"
              ? "CONFIRMED_PHISHING"
              : d.classification === "SUSPICIOUS"
              ? "SUSPICIOUS"
              : "VERIFIED_SAFE",
          riskScore: Number(d.riskScore ?? 0),
          classification:
            d.classification === "PHISHING" || d.classification === "SUSPICIOUS" ? d.classification : "SAFE",
          matchedThreatFeed: Boolean(d.matchedThreatFeed),
          threatSource: d.threatSource || null,
          cloudStatus:
            d.cloudStatus === "ONLINE" || d.cloudStatus === "TIMEOUT" || d.cloudStatus === "OFFLINE"
              ? d.cloudStatus
              : "UNKNOWN",
          indicators: Array.isArray(d.indicators) ? d.indicators.map(String) : [],
          aiExplanation: String(d.aiExplanation || ""),
          scannedAt: String(d.scannedAt || new Date().toISOString()),
          dualEngine: d.dualEngine,
        };
        return verdict;
      } catch (err) {
        lastError = err;
        if (attempt === 0) {
          // Single quick retry only on non-timeout transient hiccup
          if ((err as any)?.name === "AbortError") break;
          await new Promise((r) => setTimeout(r, 150));
        }
      }
    }
    throw lastError instanceof Error ? lastError : new Error("Backend unreachable");
  })();

  inFlightScans.set(normalized, task);
  try {
    return await task;
  } finally {
    inFlightScans.delete(normalized);
  }
}

export async function submitFalsePositiveFeedback(
  settings: ExtensionSettings,
  payload: { url: string; reason: string; verdict?: string; scanId?: string }
): Promise<{ ok: boolean; message: string }> {
  const base = settings.apiBaseUrl.replace(/\/+$/, "");
  try {
    const resp = await fetchWithTimeout(
      `${base}/api/extension/feedback`,
      {
        method: "POST",
        headers: buildHeaders(settings),
        body: JSON.stringify(payload),
      },
      5000
    );
    const json = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return { ok: false, message: json?.error?.message || `Request failed (HTTP ${resp.status})` };
    }
    return { ok: true, message: json?.message || "Report submitted to CyberShield SOC triage queue." };
  } catch {
    return { ok: false, message: "Could not reach CyberShield AI backend to submit feedback." };
  }
}
