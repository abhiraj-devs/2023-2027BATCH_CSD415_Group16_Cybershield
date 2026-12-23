# A. APPENDICES

---

## A.1 Backend REST API Summary

The CyberShield AI platform exposes a high-throughput, modular REST API gateway built with Node.js and Express.js, interfacing with in-memory feature extraction pipelines, Google Gemini 3.6 Flash Explainable AI, VirusTotal v3 threat feeds, and Firebase Firestore persistence. Table A.1 categorizes all operational endpoints by functional service group.

### Table A.1: CyberShield AI Backend REST API Specification

| Group | Endpoint | Purpose |
| :--- | :--- | :--- |
| **System & Health** | `GET /api/health` | Verifies microservice operational status, node uptime, and database connectivity. |
| | `GET /api/dashboard/summary` | Delivers aggregated SOC posture telemetry, threat counts, and active alert summaries. |
| | `GET /api/dashboard/stats` | Provides 24-hour rolling scan metrics, anomaly trends, and engine distribution counters. |
| **Phishing Detection** | `GET /api/phishing/engine-status` | Monitors latency and availability of Engine 1 (Cloud ML) and Engine 2 (Random Forest). |
| | `POST /api/phishing/analyze` | Executes 15-feature lexical extraction, consensus evaluation, and Gemini XAI explanation. |
| | `GET /api/phishing/history` | Fetches chronological audit history of analyzed URLs with verdicts and confidence scores. |
| | `GET /api/phishing/crowdsourced` | Retrieves queue of community-reported suspicious domains pending SOC analyst review. |
| | `POST /api/phishing/crowdsourced/:id/verify` | Confirms community submission and promotes indicator to global blacklist rules. |
| | `POST /api/phishing/crowdsourced/:id/discard` | Rejects benign submission and purges entry from crowdsourced triage queue. |
| **Malware Forensics** | `POST /api/malware/scan` | Correlates zero-knowledge client SHA-256 hash against 72 global antivirus vendor engines. |
| | `GET /api/malware/history` | Fetches historical catalog of analyzed binaries, detection ratios, and threat labels. |
| **Unified Quick Scan** | `POST /api/quick-scan` | Multi-vector omni-scanner evaluating URLs, SHA-256/MD5 hashes, IPv4 addresses, and domain names. |
| **Network Telemetry** | `GET /api/network/events` | Streams real-time network flow records, anomaly scores, and port protocol breakdowns. |
| | `GET /api/network/summary` | Provides aggregated bandwidth consumption, egress spikes, and active flow counts. |
| | `GET /api/network/speedtest/ping` | Measures round-trip server latency for diagnostic bandwidth benchmarking. |
| | `GET /api/network/speedtest/download` | Delivers uncompressed payload stream for inbound bandwidth throughput testing. |
| | `POST /api/network/speedtest/upload` | Ingests binary buffer to evaluate network egress bandwidth and packet integrity. |
| **Threat Intelligence** | `GET /api/threat-intelligence` | Aggregates multi-source feeds from CISA KEV, MITRE ATT&CK, AlienVault OTX, and CertStream. |
| | `GET /api/threat-intelligence/sources-status` | Returns synchronization health and ingestion timestamps across all upstream threat feeds. |
| | `POST /api/threat-intelligence/stream-next` | Simulates streaming ingestion of real-time emerging threat intelligence indicators. |
| | `POST /api/threat-intelligence/refresh` | Forces manual synchronization and cache invalidation against upstream security feeds. |
| | `POST /api/threat-intelligence/virustotal-lookup` | Queries VirusTotal API for external reputation data on hashes, IPs, and domains. |
| | `GET /api/threat-intelligence/virustotal-status` | Monitors VirusTotal v3 API quota consumption and key operational status. |
| | `POST /api/threat-intelligence/phishtank-lookup` | Cross-references target URL against live verified PhishTank database records. |
| **Alerts & Integrations** | `GET /api/alerts` | Lists unacknowledged and historical security incident alerts sorted by severity. |
| | `POST /api/alerts/:id/acknowledge` | Updates incident status to acknowledged and logs analyst resolution timestamp. |
| | `GET /api/settings/webhooks` | Fetches configured webhook dispatch URLs and minimum notification severity thresholds. |
| | `PUT /api/settings` | Updates Discord and Slack webhook URLs and alerts dispatch filtering logic. |
| | `POST /api/webhooks/test` | Dispatches simulated emergency test payload to verified Discord and Slack channels. |
| **Vulnerability & Audit** | `POST /api/vulnerability/scan` | Initiates automated vulnerability scan across simulated enterprise asset endpoints. |
| | `DELETE /api/history` | Authorizes administrative flushing of temporary audit records and forensic cache. |
| **User & Access Control** | `POST /api/auth/register` | Provisions new SOC analyst account with role validation and credential hashing. |
| | `POST /api/auth/login` | Authenticates analyst credentials and generates session tokens for authorized access. |
| | `GET /api/auth/me` | Validates session token and returns current user profile with role permissions. |
| | `POST /api/auth/delete-account` | Permanently deletes analyst profile and associated private scan metadata. |

---

## A.2 Source Code Repository

The complete source code, trained machine learning artifacts, dataset definitions, API documentation, and presentation materials are maintained in the project team's version-controlled GitHub repository:

- **Repository Identifier:** `2023-2027_BATCH_C_CSD415-Project-Phase-1_REPOSITORY`
- **Project Name:** CyberShield AI: Real-Time AI Threat Detection Platform
- **Repository URL:** `https://github.com/abhirajcsecec/cybershield-ai`
- **Academic Batch:** 2023–2027 B.Tech Computer Science and Engineering, Batch C
- **Course Code:** CSD415 Project Phase 1 (Project Group 16)
- **Institution:** College of Engineering, Chengannur (KTU)

### Key Directory Layout in Repository:
```
├── assets/                  # Architectural diagrams, DFDs, and visual assets
├── data/                    # Benchmark URL feature matrices and sample threat hashes
├── docs/                    # Comprehensive academic project documentation
│   ├── NBA_PO_PSO_MAPPING.md
│   ├── APPENDIX_A_REST_API_AND_REPO.md
│   └── Project Report/      # CSD415 Phase 1 Final Project Report (Markdown & PDF)
├── documents/               # IEEE conference paper (LaTeX), presentations, and grant proposals
├── public/                  # Static assets and Web App Manifest
├── src/                     # React 19 + TypeScript frontend application
│   ├── components/          # Dashboard, Phishing, Malware, Network, and Alerting views
│   ├── context/             # Authentication and Role-Based Access Control context
│   └── services/            # API client gateways, Web Crypto hashing, and PDF export
├── features.py              # 15-parameter lexical and Shannon entropy extractor
├── train_model.py           # Scikit-learn Random Forest model training pipeline
├── server.ts                # Full-stack Express.js REST API gateway and WebSocket server
├── firestore.rules          # Cloud Firestore Role-Based Access Control rules
└── package.json             # Node.js dependencies and build configurations
```
