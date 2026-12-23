# Performance & Request Budget

CyberShield AI enforces a strict anti-burst architecture across the frontend and backend so pages remain responsive both locally and behind strict reverse proxies.

## Request Budget

| Scenario | Budget | Enforcement |
| --- | --- | --- |
| Cold page load (any view) | `<= 6` API calls (0 duplicates) | Unified `/api/dashboard/sync`, LRU cache, in-flight deduplication |
| Idle steady state (SSE healthy) | `<= 1` persistent SSE stream per tab, `0` duplicate polls | Module-level `subscribeSingletonSse`, mutually exclusive transport |
| Idle steady state (polling fallback) | `<= 2` telemetry calls/min/tab (`0` when tab hidden) | `30s` polling interval, `visibilityState` pause, `BroadcastChannel` leader sharing |
| Full speed test run | `<= 12` total HTTP requests, `0` retries on `429` | Max `2` workers, `2` pings, `2` DL/worker, `3` UL/worker, shared `AbortController`, `30s` restart cooldown |

## Cache TTLs & Backoff Constants

- **LRU cache cap:** `100` entries (`src/services/apiClient.ts`)
- **TTL map:**
  - `/api/network/telemetry`, `/api/network/summary`, `/api/network/events`: `10s`
  - `/api/dashboard/stats`, `/api/dashboard/summary`: `15s`
  - `/api/dashboard/sync`: `25s`
  - `/api/alerts*`: `12s`
  - `/api/threat-intel*`: `30s–45s`
  - `/api/settings`: `30s`
- **Global circuit breaker backoff:** `15s -> 30s -> 60s -> 120s` (jitter `±15%`, cap `180s`). Honors `Retry-After` header (seconds or HTTP-date) when present. Resets on the first successful response after cooldown.
- **SSE broadcast & heartbeat:** `TELEMETRY_BROADCAST_MS` default `8000ms` (minimum `5000ms`), `snapshotVersion` change-skip, `28s` `: ping` keep-alive, `MAX_SSE_CLIENTS = 25`.
- **SSE recovery delay:** `90s` after explicit closure on error.
- **Upstream VirusTotal cache:** `10 min` TTL (max `200` entries), `60s` cooldown on HTTP `429`.

## Backend Rate Limit Tiers (`server.ts`)

- `trust proxy`: `1` hop
- Skipped: static assets, `/api/health`
- Passive reads: `120 req/min/IP`
- Expensive scans/lookups: `25 req/min/IP`
- Speed test & agent ingest: dedicated `networkRateLimit` tiers
- All `429` responses emit `Retry-After` and JSON `{ success: false, error: "Rate limit exceeded", retryAfterSec }`

## Verification

Run the automated anti-burst regression suite:

```bash
npm test
```

Check manually in DevTools **Network** tab:
1. Reload the dashboard and filter by `Fetch/XHR` — verify `/api/dashboard/sync` runs once with no duplicate calls.
2. Open **Network Telemetry** — verify `/api/network/stream` stays open as a single `EventStream` connection with no repeating `/api/network/telemetry` polling.
3. Switch to another browser tab for 30+ seconds — verify background requests pause completely while hidden.
4. Open a second CyberShield tab on the same origin — verify `BroadcastChannel` shares snapshots without doubling polls.
5. Run a speed test — verify `<= 12` total requests (`2` ping + `<= 4` download + `<= 6` upload + `1` record).
