# CyberShield AI

A full-stack cybersecurity monitoring dashboard and threat-analysis platform for Security Operations Centers (SOCs) and IT teams. Built with React, TypeScript, Vite, Tailwind CSS, and Node.js/Express, it unifies URL phishing detection, `.eml` email phishing forensics, static and hash-based malware analysis, real-time network telemetry, automated threat-intelligence ingestion, incident alerting, compliance audit logging, and one-click PDF reports.

---

## Core Capabilities

- **Dual-Engine Phishing URL Detection:** Combines the external **PhishGuard** cloud API (`PHISHGUARD_API_URL`) with a local pure-TypeScript **51-tree Random Forest classifier** (`server/services/localMlModel.ts`, 15 lexical/entropy features matching `python/features.py`) and heuristic scoring, plus crowd-sourced threat submission and triage.
- **Email Phishing Analyzer:** Submits uploaded `.eml` files or pasted RFC 5322 email content to the **CyberShield Email Render API** (`EMAIL_RENDER_API_URL`) with automatic fallback to local SPF/DKIM/DMARC live DNS verification, display-name brand spoofing detection, link-mismatch scoring, and attachment risk inspection.
- **Malware Forensics:** Client-side Web Worker (`src/workers/malwareForensics.worker.ts`) for non-blocking magic-byte inspection, Shannon entropy calculation, PE section/header parsing, suspicious API detection, and SHA-256/MD5/SHA-1 hashing, backed by VirusTotal v3, MalwareBazaar, and local IOC matching.
- **Network Telemetry & Speed Diagnostics:** Live `/proc/net/dev` and socket telemetry streaming over Server-Sent Events (SSE), Tor exit-node correlation, anomaly thresholding, HTTP speed tests (`ping`/`download`/`upload`), and an optional standalone Python host collector (`agent/telemetry_agent.py`).
- **Automated Threat Intelligence Pipeline:** Scheduled and on-demand feed synchronization across live CVE and IOC sources (`feedPipeline.ts`), with SSE stream updates and quick-scan lookup.
- **AI Security Explanations:** Uses the Google Gemini Interactions API (`@google/genai` via `server/services/aiAnalysisService.ts`) for human-readable threat summaries on phishing URLs, email phishing reports, malware scans, and SOC alerts, with deterministic fallback when unconfigured.
- **Alerts, Webhooks, RBAC & Audit Reports:** Incident lifecycle tracking (`NEW`, `ACKNOWLEDGED`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`), SSRF-hardened Discord/Slack webhook delivery (`webhookService.ts`), Firebase Authentication + Firestore persistence (`firestorePersistence.ts`), tamper-evident append-only audit logs (`auditLogService.ts`), and downloadable PDF forensic reports (`jsPDF`).
- **Browser Extension Workspace:** Isolated Manifest V3 browser extension (`extension/`) for Chrome/Edge and Firefox, also buildable and downloadable from `/api/extension/download`.

---

## Repository Structure

```text
.
├── index.html                  # Vite SPA entry point
├── package.json                # Workspace scripts & dependencies
├── server.ts                   # Express API gateway & Vite/static server (port 3000)
├── vite.config.ts              # Vite build & chunking configuration
├── tsconfig.json               # TypeScript compiler config (src/)
├── eslint.config.mjs           # ESLint configuration
├── firebase-blueprint.json     # Firestore schema blueprint
├── firestore.rules             # Firestore RBAC & validation security rules
├── .env.example                # Environment variable template (no secrets)
│
├── src/                        # React + Vite frontend
│   ├── main.tsx
│   ├── App.tsx
│   ├── index.css
│   ├── types.ts
│   ├── components/
│   │   ├── common/             # Shared modals, error boundary, logo, tour, banners
│   │   └── layout/             # App shell layout & auth modal
│   ├── context/                # Firebase Auth & RBAC context
│   ├── features/               # Feature modules:
│   │   ├── alerts/             # AlertsView (triage, AI explain, audit log, webhooks)
│   │   ├── dashboard/          # SOC overview & quick actions
│   │   ├── email-phishing/     # .eml upload & SPF/DKIM/DMARC inspector
│   │   ├── history/            # Unified scan history & PDF export
│   │   ├── malware/            # File/hash forensics inspector
│   │   ├── network/            # Live telemetry, anomalies & speed test
│   │   ├── phishing/           # Dual-engine URL scanner & crowdsourced feed
│   │   ├── settings/           # Theme, account & browser extension download
│   │   ├── threat-intel/       # CVE/IOC table & feed pipeline controls
│   │   └── vulnerability/      # Asset exposure scanner
│   ├── hooks/                  # Polling & singleton SSE hooks
│   ├── services/               # apiClient, API wrappers, Firebase, static malware engine, speed test
│   ├── utils/                  # PDF report generators & lazy chunk retry helper
│   └── workers/                # Client-side malware forensics Web Worker
│
├── server/                     # Node.js / Express backend modules
│   ├── middleware/             # Firebase ID token verification & RBAC resolver
│   └── services/               # AI analysis, alerts, audit logs, email analyzer,
│                               # extension builder, threat feeds, local RF ML, malware,
│                               # network telemetry, and SSRF-safe webhooks
│
├── python/                     # Reference Python ML feature extractor & RF trainer
│   ├── features.py
│   └── train_model.py
│
├── agent/                      # Standalone Python endpoint telemetry collector
├── extension/                  # Isolated Manifest V3 browser extension (Edge/Chrome & Firefox)
├── tests/                      # Automated Node test suites (tsx --test)
└── public/                     # Static icons, logos, and web manifest
```

---

## Getting Started

### Prerequisites
- **Node.js** `>= 20` (tested on `v22.x`) and `npm`
- Optional: **Python 3** (`psutil`, `requests`) for running `agent/telemetry_agent.py`

### Installation & Local Development
```bash
npm install
cp .env.example .env   # Configure optional API keys as needed
npm run dev            # Starts Express + Vite on http://localhost:3000
```

### Scripts
| Command | Purpose |
| :--- | :--- |
| `npm run dev` | Run `server.ts` with Vite middleware in development on port `3000` |
| `npm run build` | Build frontend (`vite build`) and bundle backend (`dist/server.cjs`) |
| `npm start` | Start the production server (`node dist/server.cjs`) |
| `npm run lint` | Run TypeScript type-checking (`tsc --noEmit`) |
| `npm test` | Run all unit/security test suites in `tests/` (`tsx --test`) |

---

## Configuration (`.env.example`)

All private API keys stay strictly on the server (`process.env`). Never expose secrets in `VITE_*` variables or commit `.env` files.

- `GEMINI_API_KEY`: Enables live Gemini AI threat explanations (`server/services/aiAnalysisService.ts`).
- `APP_URL`: Public base URL for webhook links and extension endpoints.
- `VIRUSTOTAL_API_KEY` / `VT_MAX_REQ_PER_MIN`: Enables live VirusTotal v3 malware lookups and rate limiting.
- `URLHAUS_AUTH_KEY`: Enables authenticated abuse.ch URLhaus threat feed ingestion.
- `EMAIL_RENDER_API_URL`: Override URL for the CyberShield Email Render API (`https://cybershield-email-api.onrender.com/api/analyze-email` by default).
- `TELEMETRY_INGEST_KEY` / `EGRESS_CAP_MBPS` / `TOR_LIST_REFRESH_MIN`: Configures authenticated endpoint telemetry ingestion (`POST /api/network/ingest`) and Tor sync behavior.

---

## Primary API Endpoints

| Domain | Endpoints |
| :--- | :--- |
| **Health & Services** | `GET /api/health`, `GET /api/services/status` |
| **Dashboard** | `GET /api/dashboard/sync`, `GET /api/dashboard/summary` |
| **Phishing URLs** | `GET /api/phishing/engine-status`, `POST /api/phishing/analyze`, `GET/DELETE /api/phishing/history` |
| **Email Phishing** | `POST /api/email/analyze`, `GET/DELETE /api/email/history` |
| **Malware Forensics** | `GET /api/malware/status`, `POST /api/malware/scan`, `POST /api/malware/analyze`, `GET/DELETE /api/malware/scans` |
| **Network & Speed Test** | `GET /api/network/summary`, `GET /api/network/events`, `GET /api/network/stream` (SSE), `POST /api/network/ingest`, `GET /api/network/speedtest/ping`, `GET /api/network/speedtest/download`, `POST /api/network/speedtest/upload` |
| **Threat Intelligence** | `GET /api/threat-intelligence`, `GET /api/threat-intelligence/pipeline-status`, `POST /api/threat-intelligence/pipeline/run`, `GET /api/threat-intelligence/stream` (SSE) |
| **Alerts & Audit Logs** | `GET/PATCH/DELETE /api/alerts`, `POST /api/alerts/:id/explain`, `GET /api/audit-logs`, `GET/PUT/PATCH/POST /api/settings` |
| **Browser Extension** | `POST /api/extension/check-url`, `POST /api/extension/scan`, `GET /api/extension/files`, `GET /api/extension/download` |

---

## Isolated Companion Workspaces

- **Browser Extension (`extension/`):** Standalone MV3 extension workspace (`cd extension && npm install && npm run build`). Includes Edge/Chrome and Firefox builds.
- **Endpoint Telemetry Agent (`agent/`):** Run `python agent/telemetry_agent.py` with `CYBERSHIELD_URL` and `TELEMETRY_INGEST_KEY` to stream live NIC and socket metrics to `/api/network/ingest`. See `agent/README.md`.
- **Python Reference Model (`python/`):** Reference `features.py` (15-feature URL extractor) and `train_model.py` matching `server/services/localMlModel.ts`.
