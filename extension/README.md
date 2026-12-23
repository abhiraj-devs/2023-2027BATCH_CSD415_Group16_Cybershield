# CyberShield Guard — Cross-Browser Manifest V3 Extension

**CyberShield Guard** protects Microsoft Edge and Mozilla Firefox users before malicious pages render using a two-tier defense connected directly to your **CyberShield AI** platform:

- **Tier 1 (Zero-Latency Blocklist):** Alarms-driven sync (`GET /api/threat-intel/blocklist` with ETag caching) compiled into `declarativeNetRequest` dynamic redirect rules, overridden cleanly by higher-priority user allowlist rules.
- **Tier 2 (Real-Time Dual-Engine AI):** `webNavigation.onBeforeNavigate` intercepts top-level HTTP/HTTPS navigations (`Strict Pre-Render` or `Smart Fast-Pass`), runs fast lexical heuristics (`heuristics.ts`), and cross-checks **PhishGuard Cloud AI** + **CyberShield Local Engine** (`POST /api/extension/scan`) with persistent LRU TTL caching and session-scoped bypass loop prevention.

## Build, Lint & Package

```bash
cd extension
npm run build        # Generates icons + builds self-contained IIFE bundles into dist/
npm run typecheck    # Strict TypeScript validation
npm run lint:firefox # Runs web-ext lint on dist/
npm run zip          # Packages cybershield-edge.zip and cybershield-firefox.zip
```

## Permissions Justification (Microsoft Partner Center & Mozilla AMO)

| Permission | Purpose / Justification |
|---|---|
| `declarativeNetRequest` | Installs dynamic `main_frame` blocklist redirect rules (to `/blocked.html`) and higher-priority user allowlist rules without inspecting page content. |
| `webNavigation` | Detects top-level (`frameId === 0`) HTTP/HTTPS navigations before rendering so uncached destinations can be evaluated in real time. |
| `storage` | Stores user preferences, LRU verdict cache (local), and ephemeral tab scan/bypass tokens (session). |
| `alarms` | Schedules periodic 30-minute threat-intel blocklist synchronization reliably in MV3 service workers (no `setInterval`). |
| `tabs` | Updates active tab URLs to interstitial warning/scanning pages and cleans up session bypass entries on tab close. |
| `activeTab` | Displays current tab security status inside the toolbar popup when explicitly opened by the user. |
| `notifications` | Alerts users when Smart Fast-Pass asynchronously blocks a critical phishing site. |
| `<all_urls>` (host) | Required so `declarativeNetRequest` redirects and pre-navigation checks apply to arbitrary websites visited by the user. |

### Firefox Data Collection Disclosure (`data_collection_permissions`)
- `required: ["browsingActivity"]`: Checked domains/URLs are sent to the user-configured CyberShield AI backend exclusively to compute real-time phishing verdicts (sensitive query parameters are redacted when enabled).

## Sideloading Guide

- **Microsoft Edge:** Open `edge://extensions` → enable **Developer mode** → click **Load unpacked** → select `extension/dist/`.
- **Mozilla Firefox:** Open `about:debugging#/runtime/this-firefox` → click **Load Temporary Add-on…** → select `extension/dist/manifest.json`.
