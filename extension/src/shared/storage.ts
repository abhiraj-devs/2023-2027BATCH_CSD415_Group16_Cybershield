import {
  storageLocalGet,
  storageLocalSet,
  storageSessionGet,
  storageSessionSet,
  storageSessionRemove,
} from "./browser";
import type {
  BlocklistSyncState,
  CacheEntry,
  ExtensionSettings,
  ExtensionStats,
  ScanVerdict,
  TabBadgeState,
} from "./types";

export const DEFAULT_SETTINGS: ExtensionSettings = {
  apiBaseUrl: "http://localhost:3000",
  apiKey: "",
  enabled: true,
  mode: "strict",
  failMode: "open",
  stripQueryParams: true,
  notifications: true,
  allowlist: [],
};

const KEYS = {
  SETTINGS: "cs_settings",
  CACHE: "cs_verdict_cache",
  SYNC: "cs_blocklist_sync",
  STATS: "cs_daily_stats",
  BLOCKED_DOMAINS: "cs_blocklist_domains",
  BLOCKED_URLS: "cs_blocklist_urls",
};

const MAX_CACHE_ENTRIES = 2000;

export const CACHE_TTL_MS = {
  VERIFIED_SAFE: 30 * 60 * 1000,
  SUSPICIOUS: 15 * 60 * 1000,
  CONFIRMED_PHISHING: 2 * 60 * 60 * 1000,
};

function todayKey(): string {
  return new Date().toISOString().slice(0, 10);
}

export async function getSettings(): Promise<ExtensionSettings> {
  const res = await storageLocalGet<Record<string, any>>(KEYS.SETTINGS);
  const stored = res[KEYS.SETTINGS] || {};
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    allowlist: Array.isArray(stored.allowlist) ? stored.allowlist : [],
  };
}

export async function saveSettings(partial: Partial<ExtensionSettings>): Promise<ExtensionSettings> {
  const current = await getSettings();
  const next: ExtensionSettings = {
    ...current,
    ...partial,
    apiBaseUrl: String(partial.apiBaseUrl ?? current.apiBaseUrl).trim().replace(/\/+$/, ""),
  };
  await storageLocalSet({ [KEYS.SETTINGS]: next });
  return next;
}

export async function getCachedVerdict(normalizedUrl: string): Promise<ScanVerdict | null> {
  const res = await storageLocalGet<Record<string, any>>(KEYS.CACHE);
  const cache: Record<string, CacheEntry> = res[KEYS.CACHE] || {};
  const entry = cache[normalizedUrl];
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    delete cache[normalizedUrl];
    await storageLocalSet({ [KEYS.CACHE]: cache });
    return null;
  }
  entry.lastAccessedAt = Date.now();
  cache[normalizedUrl] = entry;
  await storageLocalSet({ [KEYS.CACHE]: cache });
  return { ...entry.verdict, fromCache: true };
}

export async function setCachedVerdict(normalizedUrl: string, verdict: ScanVerdict): Promise<void> {
  if (verdict.verdict === "OFFLINE_ALLOW" || verdict.verdict === "OFFLINE_BLOCK" || verdict.verdict === "ALLOWLISTED") {
    return;
  }
  const ttl =
    verdict.verdict === "CONFIRMED_PHISHING" || verdict.verdict === "BLOCKLIST_MATCH"
      ? CACHE_TTL_MS.CONFIRMED_PHISHING
      : verdict.verdict === "SUSPICIOUS"
      ? CACHE_TTL_MS.SUSPICIOUS
      : CACHE_TTL_MS.VERIFIED_SAFE;

  const res = await storageLocalGet<Record<string, any>>(KEYS.CACHE);
  const cache: Record<string, CacheEntry> = res[KEYS.CACHE] || {};
  const now = Date.now();

  // Prune expired and enforce LRU bound (2,000 entries)
  for (const [k, v] of Object.entries(cache)) {
    if (!v || now > v.expiresAt) delete cache[k];
  }
  const keys = Object.keys(cache);
  if (keys.length >= MAX_CACHE_ENTRIES) {
    keys.sort((a, b) => (cache[a]?.lastAccessedAt ?? 0) - (cache[b]?.lastAccessedAt ?? 0));
    const removeCount = keys.length - MAX_CACHE_ENTRIES + 1;
    for (let i = 0; i < removeCount; i++) {
      delete cache[keys[i]];
    }
  }

  cache[normalizedUrl] = {
    verdict,
    cachedAt: now,
    expiresAt: now + ttl,
    lastAccessedAt: now,
  };
  await storageLocalSet({ [KEYS.CACHE]: cache });
}

export async function clearVerdictCache(): Promise<void> {
  await storageLocalSet({ [KEYS.CACHE]: {} });
}

export async function getSyncState(): Promise<BlocklistSyncState> {
  const res = await storageLocalGet<Record<string, any>>(KEYS.SYNC);
  return (
    res[KEYS.SYNC] || {
      version: null,
      etag: null,
      lastSyncAt: null,
      ruleCount: 0,
      domainCount: 0,
      urlCount: 0,
      lastError: null,
    }
  );
}

export async function saveSyncState(state: BlocklistSyncState): Promise<void> {
  await storageLocalSet({ [KEYS.SYNC]: state });
}

export async function saveBlocklistLists(domains: string[], urls: string[]): Promise<void> {
  await storageLocalSet({
    [KEYS.BLOCKED_DOMAINS]: domains,
    [KEYS.BLOCKED_URLS]: urls,
  });
}

export async function getBlocklistLists(): Promise<{ domains: string[]; urls: string[] }> {
  const res = await storageLocalGet<Record<string, any>>([KEYS.BLOCKED_DOMAINS, KEYS.BLOCKED_URLS]);
  return {
    domains: Array.isArray(res[KEYS.BLOCKED_DOMAINS]) ? res[KEYS.BLOCKED_DOMAINS] : [],
    urls: Array.isArray(res[KEYS.BLOCKED_URLS]) ? res[KEYS.BLOCKED_URLS] : [],
  };
}

export async function getStats(): Promise<ExtensionStats> {
  const res = await storageLocalGet<Record<string, any>>(KEYS.STATS);
  const s = res[KEYS.STATS] as ExtensionStats | undefined;
  const today = todayKey();
  if (!s || s.dateKey !== today) {
    return { dateKey: today, scannedToday: 0, blockedToday: 0 };
  }
  return s;
}

export async function incrementStats(deltaScanned = 0, deltaBlocked = 0): Promise<ExtensionStats> {
  const current = await getStats();
  const next: ExtensionStats = {
    dateKey: todayKey(),
    scannedToday: current.scannedToday + deltaScanned,
    blockedToday: current.blockedToday + deltaBlocked,
  };
  await storageLocalSet({ [KEYS.STATS]: next });
  return next;
}

// --- Session-scoped transient state (survives short service worker restarts) ---
export async function saveTabState(state: TabBadgeState): Promise<void> {
  await storageSessionSet({ [`cs_tab_${state.tabId}`]: state });
}

export async function getTabState(tabId: number): Promise<TabBadgeState | null> {
  const key = `cs_tab_${tabId}`;
  const res = await storageSessionGet<Record<string, any>>(key);
  return (res[key] as TabBadgeState) || null;
}

export async function removeTabState(tabId: number): Promise<void> {
  await storageSessionRemove([`cs_tab_${tabId}`, `cs_scan_pending_${tabId}`]);
}

export async function saveScanToken(token: string, verdict: ScanVerdict): Promise<void> {
  await storageSessionSet({ [`cs_tok_${token}`]: { verdict, expiresAt: Date.now() + 10 * 60 * 1000 } });
}

export async function getScanToken(token: string): Promise<ScanVerdict | null> {
  if (!token || token.length > 64) return null;
  const key = `cs_tok_${token}`;
  const res = await storageSessionGet<Record<string, any>>(key);
  const item = res[key];
  if (!item || Date.now() > item.expiresAt) return null;
  return item.verdict as ScanVerdict;
}
