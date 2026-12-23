import { ext, getActiveTab, sendMessage } from "../shared/browser";
import { isDomainAllowlisted, isIgnoredScheme, isPrivateOrLocalHost, normalizeDomain, safeParseUrl } from "../shared/urlUtils";
import type { ExtensionSettings, ExtensionStats, BlocklistSyncState, TabBadgeState, ScanVerdict } from "../shared/types";

const g = (id: string) => document.getElementById(id) as HTMLElement;

let currentSettings: ExtensionSettings | null = null;
let currentTabId = -1;
let currentTabUrl = "";
let currentTabDomain = "";

function formatSyncTime(iso: string | null): string {
  if (!iso) return "Never";
  const diffMin = Math.floor((Date.now() - Date.parse(iso)) / 60_000);
  if (diffMin < 1) return "Just now";
  if (diffMin < 60) return `${diffMin}m ago`;
  return `${Math.floor(diffMin / 60)}h ago`;
}

function renderBadge(el: HTMLElement, label: string, cls: string) {
  el.textContent = label;
  el.className = `badge ${cls}`;
}

function renderState(
  settings: ExtensionSettings,
  stats: ExtensionStats,
  syncState: BlocklistSyncState,
  tabState: TabBadgeState | null
) {
  currentSettings = settings;

  const globalBadge = g("globalBadge");
  const pauseBtn = g("pauseBtn");
  if (settings.enabled) {
    renderBadge(globalBadge, "ACTIVE", "badge-safe");
    pauseBtn.textContent = "Pause Protection";
  } else {
    renderBadge(globalBadge, "PAUSED", "badge-warn");
    pauseBtn.textContent = "Resume Protection";
  }

  g("statScanned").textContent = String(stats.scannedToday || 0);
  g("statBlocked").textContent = String(stats.blockedToday || 0);
  g("statRules").textContent = String(syncState.ruleCount || 0);
  g("statSync").textContent = formatSyncTime(syncState.lastSyncAt);

  const tabBadge = g("tabStatusBadge");
  const tabDomainEl = g("tabDomain");
  const tabSummary = g("tabSummary");
  const trustBtn = g("trustBtn") as HTMLButtonElement;
  const rescanBtn = g("rescanBtn") as HTMLButtonElement;

  const parsed = safeParseUrl(currentTabUrl);
  if (!currentTabUrl || isIgnoredScheme(currentTabUrl) || !parsed) {
    tabDomainEl.textContent = "Browser / Internal Page";
    tabSummary.textContent = "No external HTTP/HTTPS host to scan on this tab.";
    renderBadge(tabBadge, "IDLE", "");
    trustBtn.disabled = true;
    rescanBtn.disabled = true;
    return;
  }

  currentTabDomain = parsed.hostname.toLowerCase();
  tabDomainEl.textContent = currentTabDomain;

  if (isPrivateOrLocalHost(currentTabDomain)) {
    renderBadge(tabBadge, "LOCAL", "badge-info");
    tabSummary.textContent = "Local / private network address is exempt from remote scanning.";
    trustBtn.disabled = true;
    rescanBtn.disabled = true;
    return;
  }

  trustBtn.disabled = false;
  rescanBtn.disabled = false;

  const allowlisted = isDomainAllowlisted(currentTabDomain, settings.allowlist);
  if (!settings.enabled) {
    renderBadge(tabBadge, "PAUSED", "badge-warn");
    tabSummary.textContent = "Protection is paused. Click Resume Protection to re-enable guards.";
  } else if (allowlisted) {
    renderBadge(tabBadge, "ALLOWLISTED", "badge-info");
    tabSummary.textContent = "This domain is trusted in your allowlist.";
    trustBtn.textContent = "Remove Trust";
  } else if (tabState?.status === "blocked") {
    renderBadge(tabBadge, "BLOCKED", "badge-danger");
    tabSummary.textContent = `Threat blocked (risk ${tabState.riskScore ?? 90}/100).`;
  } else if (tabState?.status === "suspicious") {
    renderBadge(tabBadge, "SUSPICIOUS", "badge-warn");
    tabSummary.textContent = `Elevated risk detected (${tabState.riskScore ?? 55}/100).`;
  } else if (tabState?.status === "offline") {
    renderBadge(tabBadge, "OFFLINE", "badge-warn");
    tabSummary.textContent = "Backend unreachable — Fail-Open allowed navigation.";
  } else if (tabState?.status === "safe") {
    renderBadge(tabBadge, "SAFE", "badge-safe");
    tabSummary.textContent = `Verified clean (risk ${tabState.riskScore ?? 5}/100).`;
  } else {
    renderBadge(tabBadge, "MONITORED", "badge-safe");
    tabSummary.textContent = `Mode: ${settings.mode === "strict" ? "Strict Pre-Render" : "Smart Fast-Pass"}`;
  }
}

async function refresh() {
  const tab = await getActiveTab();
  currentTabId = tab?.id ?? -1;
  currentTabUrl = tab?.url ?? "";
  const res = await sendMessage({ type: "GET_POPUP_STATE", tabId: currentTabId });
  if (res?.ok) {
    renderState(res.settings, res.stats, res.syncState, res.tabState);
  }
}

g("pauseBtn").addEventListener("click", async () => {
  await sendMessage({ type: "TOGGLE_ENABLED" });
  await refresh();
});

g("optionsBtn").addEventListener("click", () => {
  ext.runtime.openOptionsPage?.();
});

g("dashboardBtn").addEventListener("click", () => {
  const base = currentSettings?.apiBaseUrl || "http://localhost:3000";
  if (/^https?:\/\//i.test(base)) {
    ext.tabs.create({ url: base });
  }
});

g("trustBtn").addEventListener("click", async () => {
  if (!currentTabDomain || !currentSettings) return;
  const dom = normalizeDomain(currentTabDomain);
  if (!dom) return;
  if (isDomainAllowlisted(dom, currentSettings.allowlist)) {
    await sendMessage({ type: "REMOVE_ALLOWLIST_DOMAIN", domain: dom });
  } else {
    await sendMessage({ type: "ALLOWLIST_DOMAIN", domain: dom });
  }
  await refresh();
});

g("rescanBtn").addEventListener("click", async () => {
  if (!currentTabUrl || currentTabId < 0) return;
  g("tabSummary").textContent = "Scanning with dual-engine AI...";
  await sendMessage({ type: "RESCAN_ACTIVE_TAB", tabId: currentTabId, url: currentTabUrl });
  await refresh();
});

g("manualScanBtn").addEventListener("click", async () => {
  const input = (g("manualUrlInput") as HTMLInputElement).value.trim();
  const out = g("manualResult");
  if (!input) return;
  out.classList.remove("hidden");
  out.textContent = "Scanning...";
  out.style.color = "#94a3b8";

  const candidate = /^https?:\/\//i.test(input) ? input : `https://${input}`;
  const res = await sendMessage({ type: "MANUAL_SCAN_URL", url: candidate });
  if (!res?.ok || !res.verdict) {
    out.textContent = res?.error || "Scan failed.";
    out.style.color = "#f87171";
    return;
  }
  const v = res.verdict as ScanVerdict;
  out.textContent = `${v.verdict.replace(/_/g, " ")} • Risk ${v.riskScore}/100 • Cloud: ${v.cloudStatus}`;
  out.style.color =
    v.verdict === "VERIFIED_SAFE" ? "#34d399" : v.verdict === "SUSPICIOUS" ? "#fbbf24" : "#f87171";
  await refresh();
});

void refresh();
