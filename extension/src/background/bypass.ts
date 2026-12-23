import { storageSessionGet, storageSessionSet, storageSessionRemove } from "../shared/browser";
import type { BypassEntry } from "../shared/types";
import { normalizeUrl, safeParseUrl } from "../shared/urlUtils";

const BYPASS_PREFIX = "cs_bypass_";
const DEFAULT_BYPASS_TTL_MS = 2 * 60 * 1000; // 2 minutes

function tabKey(tabId: number): string {
  return `${BYPASS_PREFIX}${tabId}`;
}

export async function registerBypass(
  tabId: number,
  rawUrl: string,
  ttlMs = DEFAULT_BYPASS_TTL_MS
): Promise<void> {
  const normalizedUrl = normalizeUrl(rawUrl);
  const parsed = safeParseUrl(rawUrl);
  if (!normalizedUrl || !parsed) return;

  const key = tabKey(tabId);
  const existing = await storageSessionGet<Record<string, BypassEntry[]>>(key);
  const now = Date.now();
  const list = (Array.isArray(existing[key]) ? existing[key] : []).filter(
    (e) => e && e.expiresAt > now && e.normalizedUrl !== normalizedUrl
  );

  list.push({
    tabId,
    normalizedUrl,
    domain: parsed.hostname.toLowerCase(),
    expiresAt: now + ttlMs,
    allowSubresources: true,
  });

  await storageSessionSet({ [key]: list.slice(-20) });
}

export async function hasValidBypass(tabId: number, rawUrl: string): Promise<boolean> {
  const normalizedUrl = normalizeUrl(rawUrl);
  const parsed = safeParseUrl(rawUrl);
  if (!normalizedUrl || !parsed) return false;

  const key = tabKey(tabId);
  const existing = await storageSessionGet<Record<string, BypassEntry[]>>(key);
  const list = Array.isArray(existing[key]) ? existing[key] : [];
  const now = Date.now();
  const active = list.filter((e) => e && e.expiresAt > now);
  if (active.length !== list.length) {
    await storageSessionSet({ [key]: active });
  }

  const host = parsed.hostname.toLowerCase();
  return active.some(
    (e) => e.normalizedUrl === normalizedUrl || e.domain === host
  );
}

export async function clearTabBypass(tabId: number): Promise<void> {
  await storageSessionRemove(tabKey(tabId));
}
