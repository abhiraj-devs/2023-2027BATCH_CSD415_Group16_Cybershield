import { ext, getExtensionUrl, updateTabUrl } from "../shared/browser";
import { scanUrlWithBackend, submitFalsePositiveFeedback, testBackendConnection } from "../shared/api";
import { runFastHeuristics } from "../shared/heuristics";
import {
  clearVerdictCache,
  getCachedVerdict,
  getScanToken,
  getSettings,
  getStats,
  getSyncState,
  getTabState,
  incrementStats,
  removeTabState,
  saveScanToken,
  saveSettings,
  saveTabState,
  setCachedVerdict,
} from "../shared/storage";
import {
  isDomainAllowlisted,
  isIgnoredScheme,
  isPrivateOrLocalHost,
  isSameOriginUrl,
  normalizeDomain,
  normalizeUrl,
  safeParseUrl,
} from "../shared/urlUtils";
import type { ExtensionSettings, ScanVerdict } from "../shared/types";
import {
  SYNC_ALARM_NAME,
  ensureSyncAlarm,
  reconcileDeclarativeRules,
  syncBlocklistFromServer,
} from "./blocklist";
import { clearTabBypass, hasValidBypass, registerBypass } from "./bypass";

function createScanToken(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function setBadge(tabId: number, status: "safe" | "suspicious" | "blocked" | "offline" | "paused" | "allowlisted" | "scanning") {
  if (!ext.action?.setBadgeText) return;
  try {
    if (status === "safe" || status === "allowlisted") {
      ext.action.setBadgeText({ tabId, text: "OK" });
      ext.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
    } else if (status === "suspicious" || status === "offline") {
      ext.action.setBadgeText({ tabId, text: "!" });
      ext.action.setBadgeBackgroundColor({ tabId, color: "#f59e0b" });
    } else if (status === "blocked") {
      ext.action.setBadgeText({ tabId, text: "!" });
      ext.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
    } else if (status === "paused") {
      ext.action.setBadgeText({ tabId, text: "OFF" });
      ext.action.setBadgeBackgroundColor({ tabId, color: "#475569" });
    } else {
      ext.action.setBadgeText({ tabId, text: "..." });
      ext.action.setBadgeBackgroundColor({ tabId, color: "#3b82f6" });
    }
  } catch {
    // Ignore closed tab badge updates
  }
}

function notifyThreat(title: string, message: string, settings: ExtensionSettings) {
  if (!settings.notifications || !ext.notifications?.create) return;
  try {
    ext.notifications.create(`cs_${Date.now()}`, {
      type: "basic",
      iconUrl: getExtensionUrl("icons/icon-128.png"),
      title,
      message,
    });
  } catch {
    // Ignore notification permission denial
  }
}

async function redirectToBlocked(tabId: number, verdict: ScanVerdict) {
  const token = createScanToken();
  await saveScanToken(token, verdict);
  await saveTabState({
    tabId,
    url: verdict.url,
    domain: verdict.domain,
    status: verdict.verdict === "SUSPICIOUS" ? "suspicious" : "blocked",
    riskScore: verdict.riskScore,
    verdict,
    updatedAt: Date.now(),
  });
  setBadge(tabId, verdict.verdict === "SUSPICIOUS" ? "suspicious" : "blocked");
  await incrementStats(0, 1);
  const blockedUrl = getExtensionUrl(`blocked.html?token=${encodeURIComponent(token)}&target=${encodeURIComponent(verdict.url)}`);
  await updateTabUrl(tabId, blockedUrl);
}

async function performDualEngineScan(
  tabId: number,
  normalizedUrl: string,
  settings: ExtensionSettings,
  isInterstitialHold: boolean
): Promise<ScanVerdict> {
  const cached = await getCachedVerdict(normalizedUrl);
  if (cached) {
    await incrementStats(1, 0);
    if (cached.verdict === "VERIFIED_SAFE") {
      await saveTabState({
        tabId,
        url: normalizedUrl,
        domain: cached.domain,
        status: "safe",
        riskScore: cached.riskScore,
        verdict: cached,
        updatedAt: Date.now(),
      });
      setBadge(tabId, "safe");
      if (isInterstitialHold) {
        await registerBypass(tabId, normalizedUrl);
        await updateTabUrl(tabId, normalizedUrl);
      }
      return cached;
    }
    await redirectToBlocked(tabId, cached);
    return cached;
  }

  try {
    const verdict = await scanUrlWithBackend(normalizedUrl, settings);
    await setCachedVerdict(normalizedUrl, verdict);
    await incrementStats(1, 0);

    if (verdict.verdict === "VERIFIED_SAFE") {
      await saveTabState({
        tabId,
        url: normalizedUrl,
        domain: verdict.domain,
        status: "safe",
        riskScore: verdict.riskScore,
        verdict,
        updatedAt: Date.now(),
      });
      setBadge(tabId, "safe");
      if (isInterstitialHold) {
        await registerBypass(tabId, normalizedUrl);
        await updateTabUrl(tabId, normalizedUrl);
      }
    } else {
      if (verdict.verdict === "CONFIRMED_PHISHING") {
        notifyThreat(
          "CyberShield Guard Blocked Phishing Site",
          `Blocked ${verdict.domain} (risk ${verdict.riskScore}/100).`,
          settings
        );
      }
      await redirectToBlocked(tabId, verdict);
    }
    return verdict;
  } catch {
    const parsed = safeParseUrl(normalizedUrl);
    const domain = parsed?.hostname.toLowerCase() || normalizedUrl;
    const offlineVerdict: ScanVerdict = {
      id: `offline_${Date.now()}`,
      url: normalizedUrl,
      domain,
      verdict: settings.failMode === "closed" ? "OFFLINE_BLOCK" : "OFFLINE_ALLOW",
      riskScore: settings.failMode === "closed" ? 80 : 0,
      classification: settings.failMode === "closed" ? "SUSPICIOUS" : "SAFE",
      matchedThreatFeed: false,
      cloudStatus: "OFFLINE",
      indicators: ["CyberShield AI backend could not be reached within 3,000 ms."],
      aiExplanation:
        settings.failMode === "closed"
          ? "Fail-Closed mode is active. Navigation was paused because the CyberShield AI backend is offline or timed out."
          : "Fail-Open mode allowed navigation while the CyberShield AI backend is offline.",
      scannedAt: new Date().toISOString(),
    };

    if (settings.failMode === "closed") {
      await redirectToBlocked(tabId, offlineVerdict);
    } else {
      await saveTabState({
        tabId,
        url: normalizedUrl,
        domain,
        status: "offline",
        verdict: offlineVerdict,
        updatedAt: Date.now(),
      });
      setBadge(tabId, "offline");
      if (isInterstitialHold) {
        await registerBypass(tabId, normalizedUrl);
        await updateTabUrl(tabId, normalizedUrl);
      }
    }
    return offlineVerdict;
  }
}

async function handleBeforeNavigate(details: any): Promise<void> {
  if (!details || details.frameId !== 0 || typeof details.tabId !== "number" || details.tabId < 0) return;
  const rawUrl = String(details.url || "");
  if (!rawUrl || isIgnoredScheme(rawUrl)) return;

  const normalizedUrl = normalizeUrl(rawUrl);
  const parsed = safeParseUrl(rawUrl);
  if (!normalizedUrl || !parsed) return;

  const settings = await getSettings();
  const host = parsed.hostname.toLowerCase();

  if (!settings.enabled) {
    setBadge(details.tabId, "paused");
    await saveTabState({
      tabId: details.tabId,
      url: normalizedUrl,
      domain: host,
      status: "paused",
      updatedAt: Date.now(),
    });
    return;
  }

  // Never intercept local dev/RFC1918 or the CyberShield AI dashboard origin
  if (isPrivateOrLocalHost(host) || isSameOriginUrl(normalizedUrl, settings.apiBaseUrl)) {
    return;
  }

  if (isDomainAllowlisted(host, settings.allowlist)) {
    setBadge(details.tabId, "allowlisted");
    await saveTabState({
      tabId: details.tabId,
      url: normalizedUrl,
      domain: host,
      status: "allowlisted",
      updatedAt: Date.now(),
    });
    return;
  }

  // Mandatory loop-prevention check
  if (await hasValidBypass(details.tabId, normalizedUrl)) {
    return;
  }

  // Check persistent TTL cache first to avoid unnecessary interstitial flash
  const cached = await getCachedVerdict(normalizedUrl);
  if (cached) {
    if (cached.verdict === "VERIFIED_SAFE") {
      setBadge(details.tabId, "safe");
      await saveTabState({
        tabId: details.tabId,
        url: normalizedUrl,
        domain: host,
        status: "safe",
        riskScore: cached.riskScore,
        verdict: cached,
        updatedAt: Date.now(),
      });
      return;
    }
    await redirectToBlocked(details.tabId, cached);
    return;
  }

  // Interception Mode Selection
  if (settings.mode === "smart") {
    const h = runFastHeuristics(normalizedUrl);
    if (!h.suspicious) {
      // Low-risk fast-pass: let page load, verify asynchronously
      setBadge(details.tabId, "scanning");
      void performDualEngineScan(details.tabId, normalizedUrl, settings, false);
      return;
    }
  }

  // Strict Pre-Render Mode OR suspicious Smart Fast-Pass URL: hold on scanning.html
  const scanningUrl = getExtensionUrl(
    `scanning.html?tab=${details.tabId}&target=${encodeURIComponent(normalizedUrl)}`
  );
  setBadge(details.tabId, "scanning");
  await updateTabUrl(details.tabId, scanningUrl);
}

// --- Lifecycle Listeners ---
ext.runtime.onInstalled.addListener(() => {
  void ensureSyncAlarm();
  void syncBlocklistFromServer(true);
});

ext.runtime.onStartup.addListener(() => {
  void ensureSyncAlarm();
  void syncBlocklistFromServer(false);
});

if (ext.alarms?.onAlarm) {
  ext.alarms.onAlarm.addListener((alarm: any) => {
    if (alarm?.name === SYNC_ALARM_NAME) {
      void syncBlocklistFromServer(false);
    }
  });
}

if (ext.webNavigation?.onBeforeNavigate) {
  ext.webNavigation.onBeforeNavigate.addListener((details: any) => {
    void handleBeforeNavigate(details);
  });
}

if (ext.tabs?.onRemoved) {
  ext.tabs.onRemoved.addListener((tabId: number) => {
    void clearTabBypass(tabId);
    void removeTabState(tabId);
  });
}

// --- Runtime Message Router ---
ext.runtime.onMessage.addListener((message: any, sender: any, sendResponse: (res: any) => void) => {
  const type = message?.type;
  const senderTabId = typeof sender?.tab?.id === "number" ? sender.tab.id : undefined;

  const handle = async () => {
    switch (type) {
      case "RUN_SCAN_FOR_TAB": {
        const tabId = Number(message.tabId ?? senderTabId ?? -1);
        const normalizedUrl = normalizeUrl(String(message.targetUrl || ""));
        if (tabId < 0 || !normalizedUrl) {
          return { ok: false, error: "Invalid scan target." };
        }
        const settings = await getSettings();
        const verdict = await performDualEngineScan(tabId, normalizedUrl, settings, true);
        return { ok: true, verdict };
      }

      case "GET_SCAN_TOKEN": {
        const verdict = await getScanToken(String(message.token || ""));
        return { ok: Boolean(verdict), verdict };
      }

      case "REGISTER_BYPASS": {
        const tabId = Number(message.tabId ?? senderTabId ?? -1);
        const rawUrl = String(message.url || "");
        if (tabId >= 0 && rawUrl) {
          await registerBypass(tabId, rawUrl);
          setBadge(tabId, "suspicious");
          return { ok: true };
        }
        return { ok: false };
      }

      case "GET_POPUP_STATE": {
        const tabId = Number(message.tabId ?? -1);
        const [settings, stats, syncState, tabState] = await Promise.all([
          getSettings(),
          getStats(),
          getSyncState(),
          tabId >= 0 ? getTabState(tabId) : Promise.resolve(null),
        ]);
        return { ok: true, settings, stats, syncState, tabState };
      }

      case "MANUAL_SCAN_URL": {
        const normalizedUrl = normalizeUrl(String(message.url || ""));
        if (!normalizedUrl) return { ok: false, error: "Enter a valid http:// or https:// URL." };
        const settings = await getSettings();
        try {
          const verdict = await scanUrlWithBackend(normalizedUrl, settings);
          await setCachedVerdict(normalizedUrl, verdict);
          await incrementStats(1, verdict.verdict === "VERIFIED_SAFE" ? 0 : 1);
          return { ok: true, verdict };
        } catch (err: any) {
          return { ok: false, error: err?.message || "Backend unreachable." };
        }
      }

      case "RESCAN_ACTIVE_TAB": {
        const tabId = Number(message.tabId ?? -1);
        const normalizedUrl = normalizeUrl(String(message.url || ""));
        if (tabId < 0 || !normalizedUrl) return { ok: false, error: "Invalid tab URL." };
        const settings = await getSettings();
        const verdict = await performDualEngineScan(tabId, normalizedUrl, settings, false);
        return { ok: true, verdict };
      }

      case "TOGGLE_ENABLED": {
        const current = await getSettings();
        const next = await saveSettings({ enabled: typeof message.enabled === "boolean" ? message.enabled : !current.enabled });
        await reconcileDeclarativeRules();
        return { ok: true, settings: next };
      }

      case "ALLOWLIST_DOMAIN": {
        const domain = normalizeDomain(String(message.domain || ""));
        if (!domain) return { ok: false, error: "Invalid domain." };
        const current = await getSettings();
        const allowlist = Array.from(new Set([...current.allowlist, domain]));
        const next = await saveSettings({ allowlist });
        await reconcileDeclarativeRules();
        return { ok: true, settings: next };
      }

      case "REMOVE_ALLOWLIST_DOMAIN": {
        const domain = normalizeDomain(String(message.domain || ""));
        const current = await getSettings();
        const next = await saveSettings({ allowlist: current.allowlist.filter((d) => d !== domain) });
        await reconcileDeclarativeRules();
        return { ok: true, settings: next };
      }

      case "SAVE_SETTINGS": {
        const next = await saveSettings(message.settings || {});
        await reconcileDeclarativeRules();
        return { ok: true, settings: next };
      }

      case "GET_SETTINGS": {
        const [settings, syncState, stats] = await Promise.all([
          getSettings(),
          getSyncState(),
          getStats(),
        ]);
        return { ok: true, settings, syncState, stats };
      }

      case "CLEAR_CACHE": {
        await clearVerdictCache();
        return { ok: true };
      }

      case "SYNC_BLOCKLIST": {
        const syncState = await syncBlocklistFromServer(Boolean(message.force));
        return { ok: !syncState.lastError, syncState };
      }

      case "TEST_CONNECTION": {
        const settings = await getSettings();
        const testSettings = message.apiBaseUrl
          ? { ...settings, apiBaseUrl: String(message.apiBaseUrl), apiKey: String(message.apiKey ?? settings.apiKey) }
          : settings;
        return await testBackendConnection(testSettings);
      }

      case "SUBMIT_FEEDBACK": {
        const settings = await getSettings();
        return await submitFalsePositiveFeedback(settings, {
          url: String(message.url || ""),
          reason: String(message.reason || ""),
          verdict: message.verdict ? String(message.verdict) : undefined,
          scanId: message.scanId ? String(message.scanId) : undefined,
        });
      }

      default:
        return { ok: false, error: "Unknown message type." };
    }
  };

  handle().then(sendResponse).catch((err) => {
    sendResponse({ ok: false, error: err?.message || "Internal extension error" });
  });
  return true; // keep channel open for async response
});
