import { sendMessage } from "../shared/browser";
import { normalizeDomain } from "../shared/urlUtils";
import type { BlocklistSyncState, ExtensionSettings } from "../shared/types";

const g = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

function flashSaved() {
  const badge = g("savedBadge");
  badge.style.opacity = "1";
  setTimeout(() => (badge.style.opacity = "0"), 1800);
}

function renderSync(syncState: BlocklistSyncState) {
  const summary = g("syncSummary");
  if (syncState.lastError) {
    summary.textContent = `Last sync error: ${syncState.lastError}`;
    summary.style.color = "#f87171";
  } else if (syncState.lastSyncAt) {
    summary.textContent = `${syncState.ruleCount} rules (${syncState.domainCount} domains, ${syncState.urlCount} URLs) • Synced ${new Date(syncState.lastSyncAt).toLocaleString()}`;
    summary.style.color = "#94a3b8";
  } else {
    summary.textContent = "Not synced yet";
  }
}

function renderAllowlist(domains: string[]) {
  const container = g("allowlistChips");
  while (container.firstChild) container.removeChild(container.firstChild);

  if (!domains.length) {
    const empty = document.createElement("span");
    empty.className = "dim mono";
    empty.style.fontSize = "12px";
    empty.textContent = "No allowlisted domains configured.";
    container.appendChild(empty);
    return;
  }

  for (const domain of domains) {
    const chip = document.createElement("span");
    chip.className = "chip";
    const text = document.createElement("span");
    text.textContent = domain;
    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.textContent = "×";
    removeBtn.setAttribute("aria-label", `Remove ${domain}`);
    removeBtn.addEventListener("click", async () => {
      const res = await sendMessage({ type: "REMOVE_ALLOWLIST_DOMAIN", domain });
      if (res?.ok && res.settings) {
        renderAllowlist(res.settings.allowlist);
        flashSaved();
      }
    });
    chip.appendChild(text);
    chip.appendChild(removeBtn);
    container.appendChild(chip);
  }
}

function populateForm(settings: ExtensionSettings) {
  g<HTMLInputElement>("apiBaseUrl").value = settings.apiBaseUrl;
  g<HTMLInputElement>("apiKey").value = settings.apiKey || "";
  const radios = document.querySelectorAll<HTMLInputElement>('input[name="mode"]');
  radios.forEach((r) => {
    r.checked = r.value === settings.mode;
  });
  g<HTMLInputElement>("failOpenToggle").checked = settings.failMode === "open";
  g<HTMLInputElement>("stripQueryToggle").checked = settings.stripQueryParams;
  g<HTMLInputElement>("notifyToggle").checked = settings.notifications;
  renderAllowlist(settings.allowlist || []);
}

async function saveCurrentForm() {
  const modeInput = document.querySelector<HTMLInputElement>('input[name="mode"]:checked');
  const apiBaseUrl = g<HTMLInputElement>("apiBaseUrl").value.trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(apiBaseUrl)) {
    g("connStatus").textContent = "API URL must start with http:// or https://";
    g("connStatus").style.color = "#f87171";
    return;
  }
  const res = await sendMessage({
    type: "SAVE_SETTINGS",
    settings: {
      apiBaseUrl,
      apiKey: g<HTMLInputElement>("apiKey").value.trim(),
      mode: modeInput?.value === "smart" ? "smart" : "strict",
      failMode: g<HTMLInputElement>("failOpenToggle").checked ? "open" : "closed",
      stripQueryParams: g<HTMLInputElement>("stripQueryToggle").checked,
      notifications: g<HTMLInputElement>("notifyToggle").checked,
    },
  });
  if (res?.ok) {
    flashSaved();
  }
}

async function init() {
  const res = await sendMessage({ type: "GET_SETTINGS" });
  if (res?.ok) {
    populateForm(res.settings);
    renderSync(res.syncState);
  }

  g("saveBtn").addEventListener("click", () => void saveCurrentForm());

  document.querySelectorAll('input[name="mode"], #failOpenToggle, #stripQueryToggle, #notifyToggle').forEach((node) => {
    node.addEventListener("change", () => void saveCurrentForm());
  });

  g("testConnBtn").addEventListener("click", async () => {
    const status = g("connStatus");
    status.textContent = "Testing connection...";
    status.style.color = "#94a3b8";
    const res = await sendMessage({
      type: "TEST_CONNECTION",
      apiBaseUrl: g<HTMLInputElement>("apiBaseUrl").value.trim(),
      apiKey: g<HTMLInputElement>("apiKey").value.trim(),
    });
    status.textContent = res?.message || "Connection test failed.";
    status.style.color = res?.ok ? "#34d399" : "#f87171";
  });

  g("syncNowBtn").addEventListener("click", async () => {
    const out = g("syncStatus");
    out.textContent = "Syncing Tier-1 blocklist from CyberShield AI...";
    out.style.color = "#94a3b8";
    const res = await sendMessage({ type: "SYNC_BLOCKLIST", force: true });
    if (res?.syncState) renderSync(res.syncState);
    out.textContent = res?.ok ? "Blocklist synchronized." : (res?.syncState?.lastError || "Sync failed.");
    out.style.color = res?.ok ? "#34d399" : "#f87171";
  });

  g("clearCacheBtn").addEventListener("click", async () => {
    await sendMessage({ type: "CLEAR_CACHE" });
    g("syncStatus").textContent = "Verdict cache cleared.";
    g("syncStatus").style.color = "#34d399";
  });

  g("addAllowlistBtn").addEventListener("click", async () => {
    const input = g<HTMLInputElement>("allowlistInput");
    const dom = normalizeDomain(input.value);
    if (!dom) return;
    const res = await sendMessage({ type: "ALLOWLIST_DOMAIN", domain: dom });
    if (res?.ok && res.settings) {
      input.value = "";
      renderAllowlist(res.settings.allowlist);
      flashSaved();
    }
  });
}

void init();
