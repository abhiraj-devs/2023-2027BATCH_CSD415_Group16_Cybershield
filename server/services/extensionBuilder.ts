import JSZip from "jszip";

export type ExtensionBrowser = "chromium" | "firefox";

export interface ExtensionFileEntry {
  name: string;
  description: string;
  content: string;
}

function buildManifest(browser: ExtensionBrowser, serverOrigin: string): Record<string, any> {
  const safeOrigin = serverOrigin.replace(/\/+$/, "");
  const manifest: Record<string, any> = {
    manifest_version: 3,
    name: "CyberShield AI — Real-Time Link Guard",
    version: "1.0.0",
    description:
      "Scans visited URLs and warns users before malicious or phishing pages load across Chrome, Edge, and Firefox.",
    permissions: ["tabs", "storage", "webNavigation"],
    host_permissions: [
      "http://*/*",
      "https://*/*",
      `${safeOrigin}/*`,
    ],
    action: {
      default_title: "CyberShield Link Guard",
      default_popup: "popup.html",
    },
    content_scripts: [
      {
        matches: ["http://*/*", "https://*/*"],
        js: ["content.js"],
        run_at: "document_idle",
      },
    ],
    web_accessible_resources: [
      {
        resources: ["warning.html", "warning.js", "styles.css"],
        matches: ["<all_urls>"],
      },
    ],
  };

  if (browser === "firefox") {
    manifest.background = { scripts: ["background.js"] };
    manifest.browser_specific_settings = {
      gecko: {
        id: "cybershield-guard@cec.edu.in",
        strict_min_version: "109.0",
      },
    };
  } else {
    manifest.background = { service_worker: "background.js" };
  }

  return manifest;
}

export function getExtensionFiles(browser: ExtensionBrowser, serverOrigin: string): ExtensionFileEntry[] {
  const safeOrigin = serverOrigin.replace(/\/+$/, "");

  const manifestJson = JSON.stringify(buildManifest(browser, safeOrigin), null, 2);

  const backgroundJs = `// CyberShield AI — Real-Time Pre-Navigation Guard (${browser.toUpperCase()})
const DEFAULT_API_BASE = ${JSON.stringify(safeOrigin)};
const CACHE_TTL_MS = 5 * 60 * 1000;
const scanCache = new Map();
const allowlistedUrls = new Set();

const api = typeof browser !== "undefined" ? browser : chrome;

async function getConfig() {
  return new Promise((resolve) => {
    api.storage.local.get(["enabled", "apiBase", "blockedCount", "scannedCount"], (data) => {
      resolve({
        enabled: data.enabled !== false,
        apiBase: (data.apiBase || DEFAULT_API_BASE).replace(/\\/+$/, ""),
        blockedCount: Number(data.blockedCount || 0),
        scannedCount: Number(data.scannedCount || 0),
      });
    });
  });
}

function isScannableUrl(rawUrl) {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1") return false;
    return true;
  } catch {
    return false;
  }
}

function localFastScore(rawUrl) {
  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase();
  const lower = rawUrl.toLowerCase();
  let score = 8;
  const reasons = [];

  if (parsed.protocol !== "https:") {
    score += 22;
    reasons.push("Unencrypted HTTP connection");
  }
  if (/^(?:\\d{1,3}\\.){3}\\d{1,3}$/.test(host)) {
    score += 32;
    reasons.push("Direct IP address host");
  }
  if (host.includes("xn--")) {
    score += 30;
    reasons.push("Punycode homoglyph domain");
  }
  if ((host.match(/\\./g) || []).length > 3) {
    score += 18;
    reasons.push("Excessive subdomain depth");
  }
  if ((host.match(/-/g) || []).length > 2) {
    score += 14;
    reasons.push("Multiple hyphens in domain");
  }
  const kws = ["login", "verify", "account", "update", "secure", "password", "bank", "wallet", "signin", "paypal", "apple", "netflix"];
  const hit = kws.filter((k) => lower.includes(k));
  if (hit.length > 0) {
    score += Math.min(45, hit.length * 16);
    reasons.push("Sensitive keywords: " + hit.slice(0, 3).join(", "));
  }
  score = Math.min(100, Math.max(2, score));
  return {
    url: rawUrl,
    riskScore: score,
    classification: score >= 65 ? "PHISHING" : score >= 35 ? "SUSPICIOUS" : "SAFE",
    reasons,
    source: "local-heuristic",
  };
}

async function checkUrlReputation(rawUrl) {
  const now = Date.now();
  const cached = scanCache.get(rawUrl);
  if (cached && now - cached.ts < CACHE_TTL_MS) {
    return cached.result;
  }

  const cfg = await getConfig();
  let result = localFastScore(rawUrl);

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    const resp = await fetch(cfg.apiBase + "/api/extension/check-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (resp.ok) {
      const payload = await resp.json();
      if (payload && payload.data) {
        result = payload.data;
      }
    }
  } catch {
    // Offline fallback uses instant localFastScore
  }

  scanCache.set(rawUrl, { ts: now, result });
  api.storage.local.set({ scannedCount: cfg.scannedCount + 1, lastScan: result });
  return result;
}

api.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const targetUrl = details.url;
  if (!isScannableUrl(targetUrl)) return;
  if (allowlistedUrls.has(targetUrl)) return;
  if (targetUrl.startsWith(api.runtime.getURL(""))) return;

  const cfg = await getConfig();
  if (!cfg.enabled) return;

  const verdict = await checkUrlReputation(targetUrl);
  if (verdict.classification === "PHISHING" || verdict.riskScore >= 65) {
    api.storage.local.set({ blockedCount: cfg.blockedCount + 1 });
    const warnUrl =
      api.runtime.getURL("warning.html") +
      "?url=" + encodeURIComponent(targetUrl) +
      "&score=" + encodeURIComponent(String(verdict.riskScore)) +
      "&reason=" + encodeURIComponent((verdict.reasons || []).join(" | "));
    api.tabs.update(details.tabId, { url: warnUrl });
  }
});

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "CHECK_URL" && isScannableUrl(msg.url)) {
    checkUrlReputation(msg.url).then((result) => sendResponse({ ok: true, result }));
    return true;
  }
  if (msg && msg.type === "ALLOW_ONCE" && isScannableUrl(msg.url)) {
    allowlistedUrls.add(msg.url);
    sendResponse({ ok: true });
    return true;
  }
  return false;
});
`;

  const contentJs = `// CyberShield AI — Hover Link Pre-Check
(() => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  let lastChecked = "";

  document.addEventListener("mouseover", (event) => {
    const anchor = event.target && event.target.closest ? event.target.closest("a[href]") : null;
    if (!anchor) return;
    const href = anchor.href;
    if (!href || href === lastChecked || (!href.startsWith("http://") && !href.startsWith("https://"))) return;
    lastChecked = href;

    api.runtime.sendMessage({ type: "CHECK_URL", url: href }, (res) => {
      if (api.runtime.lastError || !res || !res.ok || !res.result) return;
      if (res.result.classification === "PHISHING") {
        anchor.style.outline = "2px solid #ef4444";
        anchor.style.borderRadius = "3px";
        anchor.setAttribute("title", "CyberShield Warning: High phishing risk (" + res.result.riskScore + "/100)");
      }
    });
  }, { passive: true });
})();
`;

  const stylesCss = `body {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  background: #09090b;
  color: #f4f4f5;
}
.popup {
  width: 310px;
  padding: 16px;
}
.warn-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
}
.card {
  width: 100%;
  max-width: 560px;
  background: #111113;
  border: 1px solid #ef444466;
  border-radius: 12px;
  padding: 28px;
  box-shadow: 0 20px 60px rgba(0, 0, 0, 0.7);
}
.badge {
  display: inline-block;
  padding: 4px 10px;
  font-size: 11px;
  font-weight: 700;
  border-radius: 6px;
  background: rgba(239, 68, 68, 0.15);
  color: #f87171;
  border: 1px solid rgba(239, 68, 68, 0.35);
}
.safe-badge {
  background: rgba(16, 185, 129, 0.15);
  color: #34d399;
  border: 1px solid rgba(16, 185, 129, 0.35);
}
.url-box {
  background: #050506;
  border: 1px solid #27272a;
  border-radius: 8px;
  padding: 10px 12px;
  word-break: break-all;
  font-size: 12px;
  color: #fca5a5;
  margin: 14px 0;
}
.stats {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
  margin: 12px 0;
}
.stat {
  background: #121214;
  border: 1px solid #27272a;
  border-radius: 8px;
  padding: 10px;
}
.stat-label { font-size: 10px; color: #71717a; text-transform: uppercase; }
.stat-val { font-size: 18px; font-weight: 700; color: #f4f4f5; margin-top: 2px; }
button {
  cursor: pointer;
  border-radius: 8px;
  padding: 10px 14px;
  font-family: inherit;
  font-size: 12px;
  font-weight: 700;
  border: none;
}
.btn-primary { background: #10b981; color: #052e16; }
.btn-secondary { background: #18181b; color: #d4d4d8; border: 1px solid #27272a; }
.btn-row { display: flex; gap: 10px; margin-top: 18px; flex-wrap: wrap; }
input[type="text"] {
  width: 100%;
  box-sizing: border-box;
  background: #121214;
  border: 1px solid #27272a;
  border-radius: 6px;
  color: #e4e4e7;
  padding: 7px 9px;
  font-family: inherit;
  font-size: 11px;
  margin-top: 6px;
}
.muted { color: #a1a1aa; font-size: 11px; line-height: 1.5; }
`;

  const warningHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>CyberShield AI — Malicious Page Blocked</title>
  <link rel="stylesheet" href="styles.css" />
</head>
<body>
  <div class="warn-wrap">
    <div class="card">
      <span class="badge" id="scoreBadge">HIGH RISK PHISHING</span>
      <h1 style="margin: 14px 0 6px; font-size: 20px;">CyberShield blocked this page</h1>
      <p class="muted">Real-time link inspection flagged this destination before it finished loading to protect your credentials and device.</p>
      <div class="url-box" id="targetUrl">Unknown URL</div>
      <div class="muted" id="reasonText">Flagged by CyberShield phishing heuristics.</div>
      <div class="btn-row">
        <button class="btn-primary" id="btnBack">Go Back to Safety</button>
        <button class="btn-secondary" id="btnProceed">Proceed Anyway (Not Recommended)</button>
      </div>
    </div>
  </div>
  <script src="warning.js"></script>
</body>
</html>
`;

  const warningJs = `const api = typeof browser !== "undefined" ? browser : chrome;
const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url") || "";
const score = params.get("score") || "85";
const reason = params.get("reason") || "Suspicious phishing pattern detected";

document.getElementById("scoreBadge").textContent = "BLOCKED • RISK SCORE " + score + "/100";
document.getElementById("targetUrl").textContent = targetUrl || "(unavailable)";
document.getElementById("reasonText").textContent = "Indicators: " + reason;

document.getElementById("btnBack").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
});

document.getElementById("btnProceed").addEventListener("click", () => {
  if (!/^https?:\\/\\//i.test(targetUrl)) return;
  api.runtime.sendMessage({ type: "ALLOW_ONCE", url: targetUrl }, () => {
    window.location.href = targetUrl;
  });
});
`;

  const popupHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CyberShield Link Guard</title>
  <link rel="stylesheet" href="styles.css" />
</head>
<body>
  <div class="popup">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <div>
        <div style="font-size:13px;font-weight:700;">CyberShield Guard</div>
        <div class="muted" style="font-size:10px;">Real-time URL protection</div>
      </div>
      <span class="badge safe-badge" id="stateBadge">ACTIVE</span>
    </div>

    <div class="stats">
      <div class="stat">
        <div class="stat-label">Links Scanned</div>
        <div class="stat-val" id="scannedCount">0</div>
      </div>
      <div class="stat">
        <div class="stat-label">Blocked</div>
        <div class="stat-val" id="blockedCount" style="color:#f87171;">0</div>
      </div>
    </div>

    <div style="margin:10px 0;">
      <label class="stat-label" for="apiBase">CyberShield Server URL</label>
      <input type="text" id="apiBase" />
    </div>

    <div class="btn-row" style="margin-top:12px;">
      <button class="btn-primary" id="btnToggle" style="flex:1;">Pause Protection</button>
      <button class="btn-secondary" id="btnSave">Save</button>
    </div>
    <p class="muted" id="statusMsg" style="margin:8px 0 0;min-height:14px;"></p>
  </div>
  <script src="popup.js"></script>
</body>
</html>
`;

  const popupJs = `const api = typeof browser !== "undefined" ? browser : chrome;
const DEFAULT_API_BASE = ${JSON.stringify(safeOrigin)};

const stateBadge = document.getElementById("stateBadge");
const scannedEl = document.getElementById("scannedCount");
const blockedEl = document.getElementById("blockedCount");
const apiInput = document.getElementById("apiBase");
const btnToggle = document.getElementById("btnToggle");
const btnSave = document.getElementById("btnSave");
const statusMsg = document.getElementById("statusMsg");

function renderState(enabled) {
  stateBadge.textContent = enabled ? "ACTIVE" : "PAUSED";
  stateBadge.className = enabled ? "badge safe-badge" : "badge";
  btnToggle.textContent = enabled ? "Pause Protection" : "Resume Protection";
}

api.storage.local.get(["enabled", "apiBase", "scannedCount", "blockedCount"], (data) => {
  const enabled = data.enabled !== false;
  renderState(enabled);
  scannedEl.textContent = String(data.scannedCount || 0);
  blockedEl.textContent = String(data.blockedCount || 0);
  apiInput.value = data.apiBase || DEFAULT_API_BASE;
});

btnToggle.addEventListener("click", () => {
  api.storage.local.get(["enabled"], (data) => {
    const next = data.enabled === false;
    api.storage.local.set({ enabled: next }, () => {
      renderState(next);
      statusMsg.textContent = next ? "Protection resumed." : "Protection paused.";
    });
  });
});

btnSave.addEventListener("click", () => {
  const val = apiInput.value.trim().replace(/\\/+$/, "");
  if (!/^https?:\\/\\//i.test(val)) {
    statusMsg.textContent = "Enter a valid http:// or https:// URL.";
    return;
  }
  api.storage.local.set({ apiBase: val }, () => {
    statusMsg.textContent = "Server endpoint saved.";
  });
});
`;

  const readmeTxt = `CyberShield AI — Browser Extension (${browser === "firefox" ? "Firefox" : "Chrome / Edge"})
====================================================================

Pre-configured server endpoint: ${safeOrigin}

Installation Instructions:
${
  browser === "firefox"
    ? `1. Unzip this archive to a local folder.
2. Open Firefox and navigate to about:debugging#/runtime/this-firefox
3. Click "Load Temporary Add-on..."
4. Select manifest.json from the unzipped folder.
5. CyberShield Link Guard will begin scanning visited URLs before they load.`
    : `1. Unzip this archive to a local folder.
2. Open ${browser === "chromium" ? "chrome://extensions (or edge://extensions)" : "extensions settings"}.
3. Enable "Developer mode" (top right).
4. Click "Load unpacked" and select the unzipped folder.
5. CyberShield Link Guard will now inspect links before pages load and highlight risky hovered URLs.`
}
`;

  return [
    { name: "manifest.json", description: "Manifest V3 configuration with permissions & pre-navigation hooks", content: manifestJson },
    { name: "background.js", description: "Real-time URL scanner with backend API sync & offline heuristic fallback", content: backgroundJs },
    { name: "content.js", description: "Highlights high-risk hovered hyperlinks on web pages", content: contentJs },
    { name: "warning.html", description: "Full-page interstitial warning shown before malicious sites load", content: warningHtml },
    { name: "warning.js", description: "Safe DOM text renderer & go-back / allow-once handler", content: warningJs },
    { name: "popup.html", description: "Toolbar popup showing live scan count & toggle control", content: popupHtml },
    { name: "popup.js", description: "Popup state persistence & endpoint configuration", content: popupJs },
    { name: "styles.css", description: "Dark SOC styling shared by popup and warning page", content: stylesCss },
    { name: "README.txt", description: "Step-by-step installation guide", content: readmeTxt },
  ];
}

export async function buildExtensionZip(browser: ExtensionBrowser, serverOrigin: string): Promise<Buffer> {
  const zip = new JSZip();
  const files = getExtensionFiles(browser, serverOrigin);
  for (const file of files) {
    zip.file(file.name, file.content);
  }
  return await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
}
