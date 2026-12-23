import { ext } from "../shared/browser";
import { fetchBlocklist } from "../shared/api";
import {
  getBlocklistLists,
  getSettings,
  getSyncState,
  saveBlocklistLists,
  saveSyncState,
} from "../shared/storage";
import { normalizeDomain, safeParseUrl } from "../shared/urlUtils";
import type { BlocklistSyncState } from "../shared/types";

export const SYNC_ALARM_NAME = "cybershield-blocklist-sync";
const MAX_DYNAMIC_RULES = 4500;
const BLOCK_RULE_PRIORITY = 1;
const ALLOW_RULE_PRIORITY = 100;

// Deterministic ID allocation avoids rule collisions across updates
function hashToRuleId(seed: string, offset: number, range: number): number {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return offset + ((h >>> 0) % range);
}

export function buildDynamicRules(
  domains: string[],
  urls: string[],
  allowlist: string[],
  enabled: boolean
): any[] {
  if (!enabled) return [];

  const rules: any[] = [];
  const usedIds = new Set<number>();

  const reserveId = (seed: string, offset: number, range: number): number => {
    let id = hashToRuleId(seed, offset, range);
    while (usedIds.has(id)) {
      id = offset + ((id - offset + 1) % range);
    }
    usedIds.add(id);
    return id;
  };

  // Higher-priority allow rules guarantee user allowlist always overrides blocklist
  const uniqueAllow = Array.from(new Set(allowlist.map(normalizeDomain).filter(Boolean))).slice(0, 300);
  for (const domain of uniqueAllow) {
    rules.push({
      id: reserveId(`allow:${domain}`, 1, 900),
      priority: ALLOW_RULE_PRIORITY,
      action: { type: "allow" },
      condition: {
        urlFilter: `||${domain}^`,
        resourceTypes: ["main_frame"],
      },
    });
  }

  const remaining = Math.max(0, MAX_DYNAMIC_RULES - rules.length);
  const seenDomains = new Set<string>();
  for (const raw of domains) {
    if (rules.length >= remaining + uniqueAllow.length) break;
    const domain = normalizeDomain(raw);
    if (!domain || seenDomains.has(domain)) continue;
    seenDomains.add(domain);
    const reasonTag = encodeURIComponent(domain.slice(0, 100));
    rules.push({
      id: reserveId(`dom:${domain}`, 1000, 4000),
      priority: BLOCK_RULE_PRIORITY,
      action: {
        type: "redirect",
        redirect: { extensionPath: `/blocked.html?source=blocklist&domain=${reasonTag}` },
      },
      condition: {
        urlFilter: `||${domain}^`,
        resourceTypes: ["main_frame"],
      },
    });
  }

  const seenUrls = new Set<string>();
  for (const rawUrl of urls) {
    if (rules.length >= MAX_DYNAMIC_RULES) break;
    const parsed = safeParseUrl(rawUrl);
    if (!parsed) continue;
    const host = parsed.hostname.toLowerCase();
    if (seenDomains.has(host)) continue; // Already blocked at domain level
    const filter = `${host}${parsed.pathname}`.slice(0, 200);
    if (!filter || !/^[\x21-\x7e]+$/.test(filter) || seenUrls.has(filter)) continue;
    seenUrls.add(filter);
    const reasonTag = encodeURIComponent(host.slice(0, 100));
    rules.push({
      id: reserveId(`url:${filter}`, 5000, 4000),
      priority: BLOCK_RULE_PRIORITY,
      action: {
        type: "redirect",
        redirect: { extensionPath: `/blocked.html?source=blocklist&domain=${reasonTag}` },
      },
      condition: {
        urlFilter: `||${filter}`,
        resourceTypes: ["main_frame"],
      },
    });
  }

  return rules;
}

export async function reconcileDeclarativeRules(): Promise<number> {
  if (!ext.declarativeNetRequest?.getDynamicRules) return 0;
  const settings = await getSettings();
  const { domains, urls } = await getBlocklistLists();

  const desired = buildDynamicRules(domains, urls, settings.allowlist, settings.enabled);
  const existing = await ext.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = (existing || []).map((r: any) => r.id);

  await ext.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules: desired,
  });

  const sync = await getSyncState();
  await saveSyncState({
    ...sync,
    ruleCount: desired.length,
    domainCount: domains.length,
    urlCount: urls.length,
  });
  return desired.length;
}

export async function syncBlocklistFromServer(force = false): Promise<BlocklistSyncState> {
  const settings = await getSettings();
  const prev = await getSyncState();
  try {
    const res = await fetchBlocklist(settings, force ? null : prev.etag);
    if (res.notModified) {
      const ruleCount = await reconcileDeclarativeRules();
      const next: BlocklistSyncState = {
        ...prev,
        lastSyncAt: new Date().toISOString(),
        ruleCount,
        lastError: null,
      };
      await saveSyncState(next);
      return next;
    }

    await saveBlocklistLists(res.domains, res.urls);
    const desired = buildDynamicRules(res.domains, res.urls, settings.allowlist, settings.enabled);
    if (ext.declarativeNetRequest?.getDynamicRules) {
      const existing = await ext.declarativeNetRequest.getDynamicRules();
      await ext.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: (existing || []).map((r: any) => r.id),
        addRules: desired,
      });
    }

    const next: BlocklistSyncState = {
      version: res.version,
      etag: res.etag,
      lastSyncAt: new Date().toISOString(),
      ruleCount: desired.length,
      domainCount: res.domains.length,
      urlCount: res.urls.length,
      lastError: null,
    };
    await saveSyncState(next);
    return next;
  } catch (err: any) {
    const next: BlocklistSyncState = {
      ...prev,
      lastError: err?.message || "Sync failed",
    };
    await saveSyncState(next);
    return next;
  }
}

export async function ensureSyncAlarm(): Promise<void> {
  if (!ext.alarms?.create) return;
  try {
    ext.alarms.create(SYNC_ALARM_NAME, { periodInMinutes: 30 });
  } catch {
    // Ignore if unavailable in older test shells
  }
}
