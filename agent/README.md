# CyberShield Endpoint Telemetry Agent

Lightweight Python collector that reads local NIC throughput (`psutil.net_io_counters`) and active socket summaries (`psutil.net_connections`) and streams them every 5 seconds to CyberShield AI.

## Prerequisites
- Python 3.9+
- `TELEMETRY_INGEST_KEY` configured on the CyberShield server (Settings → Secrets or `.env`)

## Install Dependencies
```bash
pip install psutil requests
```

## Run on Linux / macOS
```bash
export TELEMETRY_INGEST_KEY="your-ingest-secret"
export CYBERSHIELD_URL="http://localhost:3000"
python3 agent/telemetry_agent.py
```

## Run on Windows (PowerShell)
```powershell
$env:TELEMETRY_INGEST_KEY = "your-ingest-secret"
$env:CYBERSHIELD_URL = "http://localhost:3000"
python agent/telemetry_agent.py
```

> Tip: On Linux/macOS, running with elevated privileges (`sudo -E`) allows `psutil` to populate process names for all active sockets. If run unprivileged, socket counts and traffic rates still stream normally.

## Optional Environment Variables
- `TELEMETRY_INTERVAL_SEC` — Reporting interval in seconds (default: `5`, min: `2`)
- `TELEMETRY_ENDPOINT_ID` — Custom endpoint ID shown in the dashboard dropdown
