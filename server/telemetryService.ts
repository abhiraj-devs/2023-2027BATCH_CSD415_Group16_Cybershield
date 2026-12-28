import fs from "fs";
import path from "path";
import os from "os";
import net from "net";
import crypto from "crypto";
import axios from "axios";
import si from "systeminformation";
import type { Request, Response, NextFunction } from "express";
import { auditLogService } from "./auditLogService";

export type TelemetrySourceMode =
  | "LIVE_HOST"
  | "AGENT_CONNECTED"
  | "SPEED_TEST_ONLY"
  | "SIMULATION_DEMO";

export type RiskBadge = "CLEAN" | "SUSPICIOUS" | "HIGH" | "CRITICAL";

export interface ProtocolBucket {
  protocol: string;
  count: number;
  percentage: number;
}

export interface BandwidthPoint {
  timestamp: string;
  timeLabel: string;
  endpointId: string;
  rxMbps: number;
  txMbps: number;
  totalMbps: number;
  pps: number;
  activeConns: number;
  sourceMode: TelemetrySourceMode;
  isSimulated?: boolean;
}

export interface EndpointInfo {
  endpointId: string;
  hostname: string;
  platform: string;
  type: "HOST" | "AGENT" | "SIMULATION";
  lastSeen: string;
  rxMbps: number;
  txMbps: number;
  pps: number;
  activeConns: number;
  listenConns: number;
  establishedConns: number;
  online: boolean;
}

export interface TrafficRow {
  id: string;
  timestamp: string;
  endpointId: string;
  hostname: string;
  sourceIp: string;
  remoteIp: string;
  remotePort: number;
  protocol: string;
  state: string;
  processName?: string;
  bytesRate: number;
  bandwidthMbps: number;
  risk: RiskBadge;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  anomalyScore: number;
  eventType: string;
  isTorExit?: boolean;
  isIocMatch?: boolean;
  isSuspiciousPort?: boolean;
  isSimulated?: boolean;
  notes?: string;
}

export interface NetworkAnomaly {
  id: string;
  timestamp: string;
  endpointId: string;
  hostname: string;
  eventType:
    | "ANOMALOUS_EGRESS"
    | "TOR_EXIT_CONNECTION"
    | "SUSPICIOUS_PORT"
    | "MALICIOUS_IP_MATCH";
  severity: "MEDIUM" | "HIGH" | "CRITICAL";
  title: string;
  message: string;
  remoteIp?: string;
  remotePort?: number;
  metricValue?: number;
  acknowledged: boolean;
  acknowledgedBy?: string;
  acknowledgedAt?: string;
  isSimulated?: boolean;
  webhookStatus: "sent" | "failed" | "pending" | "disabled";
}

export interface SpeedTestRecord {
  id: string;
  timestamp: string;
  provider: "local" | "cloudflare";
  downloadMbps: number;
  uploadMbps: number;
  peakDownloadMbps: number;
  peakUploadMbps: number;
  pingMs: number;
  jitterMs: number;
}

export interface TelemetryThresholds {
  egressCapMbps: number;
  stdDevMultiplier: number;
  watchedPorts: number[];
}

export interface TorListStatus {
  count: number;
  updatedAt: string | null;
  status: "SYNCED" | "CACHED" | "ERROR" | "LOADING";
}

export interface TelemetryAuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  details: string;
}

export interface IngestConnectionInput {
  remoteIp: string;
  remotePort: number;
  protocol: string;
  state: string;
  processName?: string;
  bytesRate?: number;
  localIp?: string;
}

export interface NetworkIngestPayload {
  endpointId: string;
  hostname: string;
  platform?: string;
  rxMbps: number;
  txMbps: number;
  pps?: number;
  activeConns?: number;
  listenConns?: number;
  establishedConns?: number;
  protocols?: Array<{ protocol: string; count: number }>;
  connections?: IngestConnectionInput[];
}

interface TelemetryCallbacks {
  getThreatIntel: () => Array<{
    indicator?: string;
    indicators?: string[];
    threatName?: string;
    severity?: string;
    indicatorType?: string;
  }>;
  pushAlert: (alert: {
    id: string;
    eventType: string;
    severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    title: string;
    message: string;
    source: string;
    acknowledged: boolean;
    webhookStatus: "sent" | "failed" | "pending" | "disabled";
    createdAt: string;
  }) => void;
  dispatchWebhook: (alert: {
    title: string;
    message: string;
    severity: string;
    eventType: string;
    source: string;
  }) => Promise<"sent" | "failed" | "disabled">;
  syncLegacyEvents: (events: any[]) => void;
}

const MAX_BANDWIDTH_POINTS = 180;
const MAX_TRAFFIC_ROWS = 500;
const MAX_ANOMALIES = 200;
const MAX_SPEED_TESTS = 25;
const MAX_AUDIT_LOGS = 200;
const POLL_INTERVAL_MS = 5_000;
const SSE_BROADCAST_MIN_MS = Math.max(5_000, Number(process.env.TELEMETRY_BROADCAST_MS) || 8_000);
const ALERT_DEDUP_COOLDOWN_MS = 60_000;
const AGENT_ONLINE_TTL_MS = 20_000;
const HOST_ENDPOINT_ID = "host-primary";

const DEFAULT_WATCHED_PORTS = [4444, 6667, 6697, 8545, 1337, 31337, 5555, 3389, 22];
const HIGH_RISK_PORTS = new Set([4444, 6667, 6697, 8545, 1337, 31337, 5555]);
const BURST_WATCH_PORTS = new Set([22, 3389]);

const PORT_LABELS: Record<number, string> = {
  4444: "Metasploit/C2 Default",
  6667: "IRC Botnet",
  6697: "IRC TLS Botnet",
  8545: "Ethereum JSON-RPC",
  1337: "Backdoor/Exploit",
  31337: "Back Orifice/C2",
  5555: "Exposed ADB",
  3389: "RDP",
  22: "SSH",
};

const DATA_DIR = path.join(process.cwd(), "data");
const TOR_CACHE_PATH = path.join(DATA_DIR, "tor_exit_nodes.json");
const TELEMETRY_STATE_PATH = path.join(DATA_DIR, "network_telemetry.json");

function isFiniteNonNeg(n: unknown): n is number {
  return typeof n === "number" && Number.isFinite(n) && n >= 0;
}

function clamp(n: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, n));
}

export function isValidIp(ip: string): boolean {
  return net.isIP(ip.trim()) !== 0;
}

function isPublicIpv4(ip: string): boolean {
  if (net.isIP(ip) !== 4) return false;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a >= 224) return false;
  return true;
}

function sanitizeText(value: unknown, maxLen = 96): string {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f<>]/g, "").trim().slice(0, maxLen);
}

function normalizeProtocol(raw: string, port?: number): string {
  const p = String(raw || "").toUpperCase();
  if (port === 443 || port === 8443 || p.includes("HTTPS") || p === "TLS") return "HTTPS";
  if (port === 80 || port === 8080 || port === 3000 || p === "HTTP") return "HTTP";
  if (port === 53 || p === "DNS") return "DNS";
  if (port === 22 || p === "SSH") return "SSH";
  if (p.includes("ICMP")) return "ICMP";
  if (p.includes("UDP")) return "UDP";
  if (p.includes("WS")) return "TCP Other";
  if (p.includes("TCP")) return "TCP Other";
  return "TCP Other";
}

function computeProtocolPercentages(counts: Map<string, number>): ProtocolBucket[] {
  const entries = Array.from(counts.entries())
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((sum, [, count]) => sum + count, 0);
  if (total === 0) return [];

  // Largest-remainder rounding so percentages sum to exactly 100
  const exact = entries.map(([protocol, count]) => {
    const rawPct = (count / total) * 100;
    const floored = Math.floor(rawPct);
    return { protocol, count, floored, remainder: rawPct - floored };
  });
  let remainderPoints = 100 - exact.reduce((s, e) => s + e.floored, 0);
  const byRemainder = [...exact].sort((a, b) => b.remainder - a.remainder);
  for (let i = 0; i < byRemainder.length && remainderPoints > 0; i++) {
    byRemainder[i].floored += 1;
    remainderPoints -= 1;
  }

  return exact.map((e) => ({
    protocol: e.protocol,
    count: e.count,
    percentage: e.floored,
  }));
}

function formatTimeLabel(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function parseProcNetDev(): { rxBytes: number; txBytes: number; rxPackets: number; txPackets: number; valid: boolean } {
  try {
    if (!fs.existsSync("/proc/net/dev")) {
      return { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0, valid: false };
    }
    const content = fs.readFileSync("/proc/net/dev", "utf8");
    const lines = content.split("\n").slice(2);
    let rxBytes = 0;
    let txBytes = 0;
    let rxPackets = 0;
    let txPackets = 0;
    let found = false;

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || !trimmed.includes(":")) continue;
      const [ifaceRaw, rest] = trimmed.split(":");
      const iface = ifaceRaw.trim();
      if (iface === "lo" || iface.startsWith("docker") || iface.startsWith("veth")) continue;
      const cols = rest.trim().split(/\s+/).map(Number);
      if (cols.length >= 10 && cols.slice(0, 10).every((n) => Number.isFinite(n) && n >= 0)) {
        rxBytes += cols[0];
        rxPackets += cols[1];
        txBytes += cols[8];
        txPackets += cols[9];
        found = true;
      }
    }
    return { rxBytes, txBytes, rxPackets, txPackets, valid: found };
  } catch {
    return { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0, valid: false };
  }
}

function decodeHexIpv4(hex: string): string {
  if (!/^[0-9A-Fa-f]{8}$/.test(hex)) return "";
  const bytes = [
    parseInt(hex.slice(6, 8), 16),
    parseInt(hex.slice(4, 6), 16),
    parseInt(hex.slice(2, 4), 16),
    parseInt(hex.slice(0, 2), 16),
  ];
  return bytes.join(".");
}

function parseProcNetSockets(): Array<{
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  protocol: string;
  state: string;
}> {
  const results: Array<{
    localIp: string;
    localPort: number;
    remoteIp: string;
    remotePort: number;
    protocol: string;
    state: string;
  }> = [];
  const stateMap: Record<string, string> = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "0A": "LISTEN",
    "07": "CLOSE",
  };
  const files: Array<{ file: string; proto: string }> = [
    { file: "/proc/net/tcp", proto: "TCP" },
    { file: "/proc/net/udp", proto: "UDP" },
  ];

  for (const { file, proto } of files) {
    try {
      if (!fs.existsSync(file)) continue;
      const lines = fs.readFileSync(file, "utf8").split("\n").slice(1);
      for (const line of lines) {
        const cols = line.trim().split(/\s+/);
        if (cols.length < 4) continue;
        const [localAddr, localPortHex] = cols[1].split(":");
        const [remoteAddr, remotePortHex] = cols[2].split(":");
        const stateHex = cols[3].toUpperCase();
        const state = stateMap[stateHex] || (proto === "UDP" ? "OPEN" : "OTHER");
        if (state === "CLOSE" || state === "OTHER") continue;
        const localIp = decodeHexIpv4(localAddr);
        const remoteIp = decodeHexIpv4(remoteAddr);
        const localPort = parseInt(localPortHex || "0", 16) || 0;
        const remotePort = parseInt(remotePortHex || "0", 16) || 0;
        if (!remoteIp) continue;
        results.push({ localIp, localPort, remoteIp, remotePort, protocol: proto, state });
      }
    } catch {
      // Ignore unreadable proc files
    }
  }
  return results.slice(0, 120);
}

export class NetworkTelemetryService {
  private callbacks: TelemetryCallbacks;
  private pollTimer: NodeJS.Timeout | null = null;
  private torTimer: NodeJS.Timeout | null = null;
  private isPolling = false;
  private demoMode = false;
  private demoTick = 0;

  private thresholds: TelemetryThresholds = {
    egressCapMbps: clamp(Number(process.env.EGRESS_CAP_MBPS) || 85, 5, 10_000),
    stdDevMultiplier: 3,
    watchedPorts: [...DEFAULT_WATCHED_PORTS],
  };

  private bandwidthHistory: BandwidthPoint[] = [];
  private trafficRows: TrafficRow[] = [];
  private anomalies: NetworkAnomaly[] = [];
  private speedTests: SpeedTestRecord[] = [];
  private auditLogs: TelemetryAuditEntry[] = [];
  private endpoints = new Map<string, EndpointInfo>();

  private lastHostSample: {
    ts: number;
    rxBytes: number;
    txBytes: number;
    rxPackets: number;
    txPackets: number;
  } | null = null;

  private hostProtocolCounts = new Map<string, number>();
  private agentProtocolCounts = new Map<string, Map<string, number>>();
  private httpTrafficWindow = {
    startedAt: Date.now(),
    rxBytes: 0,
    txBytes: 0,
    requests: 0,
    httpsCount: 0,
    httpCount: 0,
    wsCount: 0,
  };

  private torExitSet = new Set<string>();
  private torListStatus: TorListStatus = {
    count: 0,
    updatedAt: null,
    status: "LOADING",
  };

  private alertDedup = new Map<string, number>();
  private portBurstTracker = new Map<string, { count: number; windowStart: number }>();
  private subscribers = new Set<(snapshot: any) => void>();
  private lastBroadcastAt = 0;
  private snapshotVersion = 1;
  private lastBroadcastVersion = 0;
  private running = false;

  constructor(callbacks: TelemetryCallbacks) {
    this.callbacks = callbacks;
    this.loadPersistedState();
    this.loadCachedTorList();
  }

  private ensureDataDir(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    } catch {
      // Ignore read-only fs errors
    }
  }

  private loadPersistedState(): void {
    try {
      if (!fs.existsSync(TELEMETRY_STATE_PATH)) return;
      const parsed = JSON.parse(fs.readFileSync(TELEMETRY_STATE_PATH, "utf8"));
      if (parsed?.thresholds) {
        if (isFiniteNonNeg(parsed.thresholds.egressCapMbps) && parsed.thresholds.egressCapMbps >= 5) {
          this.thresholds.egressCapMbps = clamp(parsed.thresholds.egressCapMbps, 5, 10_000);
        }
        if (isFiniteNonNeg(parsed.thresholds.stdDevMultiplier) && parsed.thresholds.stdDevMultiplier >= 1) {
          this.thresholds.stdDevMultiplier = clamp(parsed.thresholds.stdDevMultiplier, 1, 10);
        }
        if (Array.isArray(parsed.thresholds.watchedPorts)) {
          const validPorts = parsed.thresholds.watchedPorts
            .map(Number)
            .filter((p: number) => Number.isInteger(p) && p >= 1 && p <= 65535)
            .slice(0, 40);
          if (validPorts.length > 0) this.thresholds.watchedPorts = validPorts;
        }
      }
      if (Array.isArray(parsed?.speedTests)) {
        this.speedTests = parsed.speedTests.slice(0, MAX_SPEED_TESTS);
      }
    } catch {
      // Ignore corrupt cache file
    }
  }

  private savePersistedState(): void {
    try {
      this.ensureDataDir();
      fs.writeFileSync(
        TELEMETRY_STATE_PATH,
        JSON.stringify(
          {
            thresholds: this.thresholds,
            speedTests: this.speedTests.slice(0, MAX_SPEED_TESTS),
          },
          null,
          2
        ),
        "utf8"
      );
    } catch {
      // Non-fatal
    }
  }

  private loadCachedTorList(): void {
    try {
      if (!fs.existsSync(TOR_CACHE_PATH)) return;
      const parsed = JSON.parse(fs.readFileSync(TOR_CACHE_PATH, "utf8"));
      if (Array.isArray(parsed?.ips) && parsed.ips.length > 0) {
        this.torExitSet = new Set(parsed.ips.filter((ip: unknown) => typeof ip === "string" && isValidIp(ip)));
        this.torListStatus = {
          count: this.torExitSet.size,
          updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : null,
          status: "CACHED",
        };
      }
    } catch {
      // Ignore corrupt cache
    }
  }

  public async refreshTorExitList(): Promise<TorListStatus> {
    try {
      const resp = await axios.get("https://check.torproject.org/torbulkexitlist", {
        timeout: 8000,
        responseType: "text",
      });
      const text = typeof resp.data === "string" ? resp.data : String(resp.data || "");
      const ips = text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith("#") && net.isIP(line) === 4);

      if (ips.length > 0) {
        const nextSet = new Set(ips);
        let changed = nextSet.size !== this.torExitSet.size;
        if (!changed) {
          for (const ip of nextSet) {
            if (!this.torExitSet.has(ip)) {
              changed = true;
              break;
            }
          }
        }
        this.torExitSet = nextSet;
        const updatedAt = new Date().toISOString();
        this.torListStatus = {
          count: this.torExitSet.size,
          updatedAt,
          status: "SYNCED",
        };
        if (changed || !fs.existsSync(TOR_CACHE_PATH)) {
          try {
            this.ensureDataDir();
            fs.writeFileSync(TOR_CACHE_PATH, JSON.stringify({ updatedAt, ips }), "utf8");
          } catch {
            // Non-fatal
          }
        }
      }
    } catch {
      this.torListStatus = {
        count: this.torExitSet.size,
        updatedAt: this.torListStatus.updatedAt,
        status: this.torExitSet.size > 0 ? "CACHED" : "ERROR",
      };
    }
    return this.torListStatus;
  }

  public start(): void {
    if (this.running) return;
    this.running = true;
    const refreshMinutes = clamp(Number(process.env.TOR_LIST_REFRESH_MIN) || 60, 10, 1440);
    const cacheAgeMs = this.torListStatus.updatedAt
      ? Date.now() - Date.parse(this.torListStatus.updatedAt)
      : Number.POSITIVE_INFINITY;
    if (this.torExitSet.size === 0 || !Number.isFinite(cacheAgeMs) || cacheAgeMs > 30 * 60_000) {
      const bootTorTimer = setTimeout(() => {
        if (this.running) void this.refreshTorExitList();
      }, 20_000);
      bootTorTimer.unref?.();
    }
    this.torTimer = setInterval(() => {
      void this.refreshTorExitList();
    }, refreshMinutes * 60 * 1000);

    const scheduleNextPoll = () => {
      if (!this.running) return;
      this.pollTimer = setTimeout(async () => {
        try {
          await this.pollHostTelemetry();
        } finally {
          scheduleNextPoll();
        }
      }, POLL_INTERVAL_MS);
    };

    void this.pollHostTelemetry().finally(() => scheduleNextPoll());
  }

  public stop(): void {
    this.running = false;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.torTimer) {
      clearInterval(this.torTimer);
      this.torTimer = null;
    }
  }

  /** Layer C: Express middleware logging CyberShield's own inbound/outbound HTTP traffic. */
  public createHttpObserverMiddleware() {
    return (req: Request, res: Response, next: NextFunction) => {
      if (req.path === "/api/network/stream" || req.path === "/api/health") {
        return next();
      }
      const reqBytes = Number(req.headers["content-length"]) || 0;
      const isHttps =
        req.secure || String(req.headers["x-forwarded-proto"] || "").toLowerCase().includes("https");
      const isWs = String(req.headers.upgrade || "").toLowerCase() === "websocket";

      let countedResBytes = 0;
      const origWrite = res.write.bind(res);
      const origEnd = res.end.bind(res);

      res.write = ((chunk: any, ...args: any[]) => {
        if (chunk) {
          countedResBytes += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk));
        }
        return (origWrite as any)(chunk, ...args);
      }) as typeof res.write;

      res.end = ((chunk: any, ...args: any[]) => {
        if (chunk) {
          countedResBytes += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk));
        }
        this.httpTrafficWindow.rxBytes += reqBytes;
        this.httpTrafficWindow.txBytes += countedResBytes;
        this.httpTrafficWindow.requests += 1;
        if (isWs) this.httpTrafficWindow.wsCount += 1;
        else if (isHttps) this.httpTrafficWindow.httpsCount += 1;
        else this.httpTrafficWindow.httpCount += 1;
        return (origEnd as any)(chunk, ...args);
      }) as typeof res.end;

      next();
    };
  }

  private pushBandwidthPoint(pt: BandwidthPoint): void {
    this.bandwidthHistory.push(pt);
    if (this.bandwidthHistory.length > MAX_BANDWIDTH_POINTS) {
      this.bandwidthHistory.splice(0, this.bandwidthHistory.length - MAX_BANDWIDTH_POINTS);
    }
  }

  private pushTrafficRow(row: TrafficRow): void {
    this.trafficRows.unshift(row);
    if (this.trafficRows.length > MAX_TRAFFIC_ROWS) {
      this.trafficRows.length = MAX_TRAFFIC_ROWS;
    }
    this.callbacks.syncLegacyEvents(
      this.trafficRows.slice(0, 60).map((r) => ({
        id: r.id,
        timestamp: r.timestamp,
        sourceIp: r.sourceIp,
        destinationIp: r.remoteIp,
        protocol: r.protocol === "TCP Other" ? "TCP" : r.protocol === "HTTP" ? "HTTPS" : r.protocol,
        port: r.remotePort,
        bytes: Math.round(r.bytesRate),
        packets: 1,
        bandwidthMbps: r.bandwidthMbps,
        severity: r.severity,
        anomalyScore: r.anomalyScore,
        eventType: r.eventType,
      }))
    );
  }

  private getEgressStats(excludeCurrent = true): { mean: number; stdDev: number; count: number } {
    const slice = excludeCurrent ? this.bandwidthHistory.slice(0, -1) : this.bandwidthHistory;
    const realSamples = slice.filter((p) => !p.isSimulated).map((p) => p.txMbps);
    const n = realSamples.length;
    if (n === 0) return { mean: 0, stdDev: 0, count: 0 };
    const mean = realSamples.reduce((a, b) => a + b, 0) / n;
    const variance = realSamples.reduce((a, b) => a + (b - mean) ** 2, 0) / n;
    return { mean, stdDev: Math.sqrt(variance), count: n };
  }

  private matchThreatIntel(ip: string): { matched: boolean; threatName?: string; severity?: string } {
    if (!ip || !isValidIp(ip)) return { matched: false };
    const list = this.callbacks.getThreatIntel() || [];
    for (const item of list) {
      const primary = String(item.indicator || "").trim();
      if (primary === ip) {
        return { matched: true, threatName: item.threatName, severity: item.severity };
      }
      if (Array.isArray(item.indicators) && item.indicators.some((ind) => String(ind).trim() === ip)) {
        return { matched: true, threatName: item.threatName, severity: item.severity };
      }
    }
    return { matched: false };
  }

  private recordAnomaly(input: {
    endpointId: string;
    hostname: string;
    eventType: NetworkAnomaly["eventType"];
    severity: NetworkAnomaly["severity"];
    title: string;
    message: string;
    remoteIp?: string;
    remotePort?: number;
    metricValue?: number;
    isSimulated?: boolean;
  }): NetworkAnomaly | null {
    const dedupKey = `${input.endpointId}|${input.eventType}|${input.remoteIp || ""}|${input.remotePort || ""}`;
    const now = Date.now();
    const lastFired = this.alertDedup.get(dedupKey);
    if (lastFired && now - lastFired < ALERT_DEDUP_COOLDOWN_MS) {
      return null;
    }
    this.alertDedup.set(dedupKey, now);

    const anomaly: NetworkAnomaly = {
      id: `net_anom_${now}_${Math.floor(Math.random() * 1000)}`,
      timestamp: new Date(now).toISOString(),
      endpointId: input.endpointId,
      hostname: sanitizeText(input.hostname, 64),
      eventType: input.eventType,
      severity: input.severity,
      title: sanitizeText(input.title, 120),
      message: sanitizeText(input.message, 320),
      remoteIp: input.remoteIp,
      remotePort: input.remotePort,
      metricValue: input.metricValue,
      acknowledged: false,
      isSimulated: input.isSimulated,
      webhookStatus: "pending",
    };

    this.anomalies.unshift(anomaly);
    if (this.anomalies.length > MAX_ANOMALIES) {
      this.anomalies.length = MAX_ANOMALIES;
    }

    const alertRecord = {
      id: anomaly.id,
      eventType: anomaly.eventType,
      severity: anomaly.severity,
      title: input.isSimulated ? `[SIMULATION] ${anomaly.title}` : anomaly.title,
      message: anomaly.message,
      source: `Network Telemetry (${anomaly.hostname})`,
      acknowledged: false,
      webhookStatus: "pending" as "sent" | "failed" | "pending" | "disabled",
      createdAt: anomaly.timestamp,
    };
    this.callbacks.pushAlert(alertRecord);

    void this.callbacks
      .dispatchWebhook({
        title: alertRecord.title,
        message: alertRecord.message,
        severity: alertRecord.severity,
        eventType: alertRecord.eventType,
        source: alertRecord.source,
      })
      .then((status) => {
        anomaly.webhookStatus = status;
        alertRecord.webhookStatus = status;
      })
      .catch(() => {
        anomaly.webhookStatus = "failed";
        alertRecord.webhookStatus = "failed";
      });

    return anomaly;
  }

  private evaluateEgressSpike(endpointId: string, hostname: string, txMbps: number, isSimulated = false): void {
    const hardCapHit = txMbps > this.thresholds.egressCapMbps;
    const stats = this.getEgressStats(true);
    const statSpike =
      !isSimulated &&
      stats.count >= 10 &&
      txMbps > stats.mean + this.thresholds.stdDevMultiplier * stats.stdDev &&
      txMbps > stats.mean * 2.5 &&
      txMbps > 10;

    if (hardCapHit || statSpike) {
      const reason = hardCapHit
        ? `exceeded hard cap of ${this.thresholds.egressCapMbps} Mbps`
        : `exceeded rolling baseline (μ=${stats.mean.toFixed(1)}, σ=${stats.stdDev.toFixed(1)} Mbps)`;
      this.recordAnomaly({
        endpointId,
        hostname,
        eventType: "ANOMALOUS_EGRESS",
        severity: "HIGH",
        title: `Outbound Egress Spike (${txMbps.toFixed(1)} Mbps)`,
        message: `${hostname} transmitted ${txMbps.toFixed(2)} Mbps outbound — ${reason}.`,
        metricValue: Number(txMbps.toFixed(2)),
        isSimulated,
      });
    }
  }

  private evaluateConnection(
    endpointId: string,
    hostname: string,
    conn: IngestConnectionInput,
    isSimulated = false
  ): TrafficRow {
    const remoteIp = sanitizeText(conn.remoteIp, 45);
    const remotePort = Number.isInteger(conn.remotePort) ? clamp(conn.remotePort, 0, 65535) : 0;
    const protocol = normalizeProtocol(conn.protocol, remotePort);
    const state = sanitizeText(conn.state || "ESTABLISHED", 20).toUpperCase();
    const processName = conn.processName ? sanitizeText(conn.processName, 48) : undefined;
    const bytesRate = isFiniteNonNeg(conn.bytesRate) ? conn.bytesRate : 0;
    const bandwidthMbps = Number(((bytesRate * 8) / 1_000_000).toFixed(2));
    const nowIso = new Date().toISOString();

    const isTorExit = isPublicIpv4(remoteIp) && this.torExitSet.has(remoteIp);
    const iocMatch = this.matchThreatIntel(remoteIp);
    const isWatchedPort = this.thresholds.watchedPorts.includes(remotePort);
    let isSuspiciousPort = false;
    let portSeverity: "MEDIUM" | "HIGH" = "HIGH";

    if (isWatchedPort && remotePort > 0) {
      if (HIGH_RISK_PORTS.has(remotePort)) {
        isSuspiciousPort = true;
        portSeverity = "HIGH";
      } else if (BURST_WATCH_PORTS.has(remotePort)) {
        const key = `${endpointId}|${remotePort}`;
        const now = Date.now();
        const tracker = this.portBurstTracker.get(key);
        if (!tracker || now - tracker.windowStart > 30_000) {
          this.portBurstTracker.set(key, { count: 1, windowStart: now });
        } else {
          tracker.count += 1;
          if (tracker.count >= 5) {
            isSuspiciousPort = true;
            portSeverity = "MEDIUM";
          }
        }
      } else {
        isSuspiciousPort = true;
        portSeverity = "HIGH";
      }
    }

    let risk: RiskBadge = "CLEAN";
    let severity: TrafficRow["severity"] = "INFO";
    let anomalyScore = 5;
    let eventType = isSimulated ? "SIMULATED_FLOW" : `${protocol}_FLOW`;
    const notes: string[] = [];

    if (iocMatch.matched) {
      risk = "CRITICAL";
      severity = "CRITICAL";
      anomalyScore = 95;
      eventType = "MALICIOUS_IP_MATCH";
      notes.push(`Matched IOC: ${iocMatch.threatName || remoteIp}`);
      this.recordAnomaly({
        endpointId,
        hostname,
        eventType: "MALICIOUS_IP_MATCH",
        severity: "CRITICAL",
        title: `Threat Intel IOC Match: ${remoteIp}`,
        message: `${hostname} connected to known malicious IP ${remoteIp}:${remotePort} (${iocMatch.threatName || "Threat Feed IOC"}).`,
        remoteIp,
        remotePort,
        isSimulated,
      });
    } else if (isTorExit) {
      risk = "HIGH";
      severity = "HIGH";
      anomalyScore = 82;
      eventType = "TOR_EXIT_CONNECTION";
      notes.push("Verified Tor exit relay");
      this.recordAnomaly({
        endpointId,
        hostname,
        eventType: "TOR_EXIT_CONNECTION",
        severity: "HIGH",
        title: `Tor Exit Node Connection: ${remoteIp}`,
        message: `${hostname} established traffic with active Tor exit relay ${remoteIp}:${remotePort}.`,
        remoteIp,
        remotePort,
        isSimulated,
      });
    } else if (isSuspiciousPort) {
      risk = portSeverity === "HIGH" ? "HIGH" : "SUSPICIOUS";
      severity = portSeverity;
      anomalyScore = portSeverity === "HIGH" ? 78 : 55;
      eventType = "SUSPICIOUS_PORT";
      const label = PORT_LABELS[remotePort] || "Watched Port";
      notes.push(`High-risk port ${remotePort} (${label})`);
      this.recordAnomaly({
        endpointId,
        hostname,
        eventType: "SUSPICIOUS_PORT",
        severity: portSeverity,
        title: `Suspicious Port ${remotePort} (${label})`,
        message: `${hostname} opened outbound ${protocol} traffic to ${remoteIp}:${remotePort} (${label}).`,
        remoteIp,
        remotePort,
        isSimulated,
      });
    }

    return {
      id: `tf_${Date.now()}_${Math.floor(Math.random() * 10000)}`,
      timestamp: nowIso,
      endpointId,
      hostname: sanitizeText(hostname, 64),
      sourceIp: sanitizeText(conn.localIp || "local", 45),
      remoteIp,
      remotePort,
      protocol,
      state,
      processName,
      bytesRate,
      bandwidthMbps,
      risk,
      severity,
      anomalyScore,
      eventType,
      isTorExit,
      isIocMatch: iocMatch.matched,
      isSuspiciousPort,
      isSimulated,
      notes: notes.length > 0 ? notes.join(" • ") : undefined,
    };
  }

  private async pollHostTelemetry(): Promise<void> {
    if (this.isPolling) return;
    this.isPolling = true;
    try {
      const now = Date.now();
      const nowIso = new Date(now).toISOString();

      // Layer A: systeminformation v6 async/await, with Linux /proc/net fallback if container returns zeros
      let rxBytes = 0;
      let txBytes = 0;
      let rxPackets = 0;
      let txPackets = 0;

      try {
        const stats = await si.networkStats("*");
        if (Array.isArray(stats)) {
          for (const iface of stats) {
            if (!iface || iface.iface === "lo") continue;
            rxBytes += Number(iface.rx_bytes) || 0;
            txBytes += Number(iface.tx_bytes) || 0;
            rxPackets += Number(iface.rx_packets) || 0;
            txPackets += Number(iface.tx_packets) || 0;
          }
        }
      } catch {
        // Fallback below
      }

      if (rxBytes === 0 && txBytes === 0) {
        const proc = parseProcNetDev();
        if (proc.valid) {
          rxBytes = proc.rxBytes;
          txBytes = proc.txBytes;
          rxPackets = proc.rxPackets;
          txPackets = proc.txPackets;
        }
      }

      // Layer C: Express HTTP observer deltas
      const httpElapsedSec = Math.max(0.5, (now - this.httpTrafficWindow.startedAt) / 1000);
      const httpRxMbps = (this.httpTrafficWindow.rxBytes * 8) / (httpElapsedSec * 1_000_000);
      const httpTxMbps = (this.httpTrafficWindow.txBytes * 8) / (httpElapsedSec * 1_000_000);
      const httpSnapshot = { ...this.httpTrafficWindow };
      this.httpTrafficWindow = {
        startedAt: now,
        rxBytes: 0,
        txBytes: 0,
        requests: 0,
        httpsCount: 0,
        httpCount: 0,
        wsCount: 0,
      };

      // Compute host NIC delta rates (ignore negative wraparounds)
      let rxMbps = 0;
      let txMbps = 0;
      let pps = 0;

      if (this.lastHostSample) {
        const deltaSec = Math.max(0.5, (now - this.lastHostSample.ts) / 1000);
        const deltaRx = rxBytes - this.lastHostSample.rxBytes;
        const deltaTx = txBytes - this.lastHostSample.txBytes;
        const deltaRxPkt = rxPackets - this.lastHostSample.rxPackets;
        const deltaTxPkt = txPackets - this.lastHostSample.txPackets;

        if (deltaRx >= 0 && deltaTx >= 0) {
          rxMbps = (deltaRx * 8) / (deltaSec * 1_000_000);
          txMbps = (deltaTx * 8) / (deltaSec * 1_000_000);
        }
        if (deltaRxPkt >= 0 && deltaTxPkt >= 0) {
          pps = Math.round((deltaRxPkt + deltaTxPkt) / deltaSec);
        }
      }

      this.lastHostSample = { ts: now, rxBytes, txBytes, rxPackets, txPackets };

      // Combine HTTP observer floor only if host NIC counters were completely unavailable
      if (rxBytes === 0 && txBytes === 0) {
        rxMbps = httpRxMbps;
        txMbps = httpTxMbps;
      }

      rxMbps = Number(clamp(Number.isFinite(rxMbps) ? rxMbps : 0, 0, 100_000).toFixed(3));
      txMbps = Number(clamp(Number.isFinite(txMbps) ? txMbps : 0, 0, 100_000).toFixed(3));

      // Active connections via systeminformation v6 or /proc/net/{tcp,udp}
      let rawConns: Array<{
        localIp: string;
        localPort: number;
        remoteIp: string;
        remotePort: number;
        protocol: string;
        state: string;
        processName?: string;
      }> = [];

      try {
        const siConns = await si.networkConnections();
        if (Array.isArray(siConns) && siConns.length > 0) {
          rawConns = siConns.slice(0, 120).map((c: any) => ({
            localIp: String(c.localAddress || "0.0.0.0"),
            localPort: Number(c.localPort) || 0,
            remoteIp: String(c.peerAddress || "0.0.0.0"),
            remotePort: Number(c.peerPort) || 0,
            protocol: String(c.protocol || "TCP").toUpperCase(),
            state: String(c.state || "ESTABLISHED").toUpperCase(),
            processName: c.process ? String(c.process) : undefined,
          }));
        }
      } catch {
        // Fallback below
      }

      if (rawConns.length === 0) {
        rawConns = parseProcNetSockets();
      }

      const seen = new Set<string>();
      const dedupedConns = rawConns.filter((c) => {
        const key = `${c.protocol}|${c.localIp}:${c.localPort}|${c.remoteIp}:${c.remotePort}|${c.state}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });

      const establishedConns = dedupedConns.filter((c) => c.state === "ESTABLISHED").length;
      const listenConns = dedupedConns.filter((c) => c.state === "LISTEN").length;
      const activeConns = establishedConns + listenConns + dedupedConns.filter((c) => c.state === "SYN_SENT").length;

      const protoCounts = new Map<string, number>();
      for (const c of dedupedConns) {
        const label = normalizeProtocol(c.protocol, c.remotePort || c.localPort);
        protoCounts.set(label, (protoCounts.get(label) || 0) + 1);
      }
      if (httpSnapshot.httpsCount > 0) {
        protoCounts.set("HTTPS", (protoCounts.get("HTTPS") || 0) + httpSnapshot.httpsCount);
      }
      if (httpSnapshot.httpCount > 0) {
        protoCounts.set("HTTP", (protoCounts.get("HTTP") || 0) + httpSnapshot.httpCount);
      }
      if (httpSnapshot.wsCount > 0) {
        protoCounts.set("TCP Other", (protoCounts.get("TCP Other") || 0) + httpSnapshot.wsCount);
      }
      this.hostProtocolCounts = protoCounts;

      const hostname = os.hostname() || "cybershield-host";
      const hasHostData = rxBytes > 0 || txBytes > 0 || dedupedConns.length > 0;
      const mode: TelemetrySourceMode = hasHostData ? "LIVE_HOST" : "SPEED_TEST_ONLY";

      this.endpoints.set(HOST_ENDPOINT_ID, {
        endpointId: HOST_ENDPOINT_ID,
        hostname,
        platform: `${os.platform()} ${os.arch()}`,
        type: "HOST",
        lastSeen: nowIso,
        rxMbps,
        txMbps,
        pps,
        activeConns: Math.max(activeConns, httpSnapshot.requests > 0 ? 1 : 0),
        listenConns,
        establishedConns,
        online: true,
      });

      // Only push a host traffic point when simulation replay isn't overriding
      if (!this.demoMode) {
        this.pushBandwidthPoint({
          timestamp: nowIso,
          timeLabel: formatTimeLabel(nowIso),
          endpointId: HOST_ENDPOINT_ID,
          rxMbps,
          txMbps,
          totalMbps: Number((rxMbps + txMbps).toFixed(3)),
          pps,
          activeConns: Math.max(activeConns, httpSnapshot.requests > 0 ? 1 : 0),
          sourceMode: mode,
        });

        this.evaluateEgressSpike(HOST_ENDPOINT_ID, hostname, txMbps, false);

        // Correlate public outbound sockets against Tor exit list, IOCs, and high-risk ports
        const externalConns = dedupedConns
          .filter((c) => c.state === "ESTABLISHED" && isPublicIpv4(c.remoteIp))
          .slice(0, 12);

        for (const conn of externalConns) {
          const row = this.evaluateConnection(HOST_ENDPOINT_ID, hostname, conn, false);
          if (row.risk !== "CLEAN" || this.trafficRows.length < 25) {
            this.pushTrafficRow(row);
          }
        }
      } else {
        this.emitDemoTick();
      }

      this.snapshotVersion += 1;
      this.broadcastSnapshot();
    } catch {
      // Keep polling safely on transient errors
    } finally {
      this.isPolling = false;
    }
  }

  private emitDemoTick(): void {
    this.demoTick += 1;
    const nowIso = new Date().toISOString();
    const demoEndpointId = "sim-replay-01";
    const demoHost = "demo-laptop-replay";

    const scenarios: Array<IngestConnectionInput & { rxMbps: number; txMbps: number; pps: number }> = [
      { rxMbps: 14.2, txMbps: 6.8, pps: 1850, remoteIp: "1.1.1.1", remotePort: 443, protocol: "HTTPS", state: "ESTABLISHED", processName: "chrome.exe" },
      { rxMbps: 8.5, txMbps: 96.4, pps: 9420, remoteIp: "198.51.100.44", remotePort: 4444, protocol: "TCP", state: "ESTABLISHED", processName: "nc.exe" },
      { rxMbps: 11.4, txMbps: 22.1, pps: 2340, remoteIp: Array.from(this.torExitSet)[0] || "185.220.101.1", remotePort: 9001, protocol: "TCP", state: "ESTABLISHED", processName: "tor-client" },
      { rxMbps: 19.3, txMbps: 12.7, pps: 2110, remoteIp: "8.8.8.8", remotePort: 53, protocol: "UDP", state: "ESTABLISHED", processName: "systemd-resolved" },
    ];
    const pick = scenarios[this.demoTick % scenarios.length];

    this.endpoints.set(demoEndpointId, {
      endpointId: demoEndpointId,
      hostname: demoHost,
      platform: "Simulation Replay",
      type: "SIMULATION",
      lastSeen: nowIso,
      rxMbps: pick.rxMbps,
      txMbps: pick.txMbps,
      pps: pick.pps,
      activeConns: 18 + (this.demoTick % 7),
      listenConns: 4,
      establishedConns: 14 + (this.demoTick % 7),
      online: true,
    });

    this.pushBandwidthPoint({
      timestamp: nowIso,
      timeLabel: formatTimeLabel(nowIso),
      endpointId: demoEndpointId,
      rxMbps: pick.rxMbps,
      txMbps: pick.txMbps,
      totalMbps: Number((pick.rxMbps + pick.txMbps).toFixed(2)),
      pps: pick.pps,
      activeConns: 18 + (this.demoTick % 7),
      sourceMode: "SIMULATION_DEMO",
      isSimulated: true,
    });

    this.evaluateEgressSpike(demoEndpointId, demoHost, pick.txMbps, true);
    const row = this.evaluateConnection(demoEndpointId, demoHost, pick, true);
    this.pushTrafficRow(row);
  }

  public ingestAgentPayload(payload: NetworkIngestPayload): {
    acceptedConnections: number;
    anomaliesTriggered: number;
  } {
    const endpointId = sanitizeText(payload.endpointId, 64);
    const hostname = sanitizeText(payload.hostname, 64);
    const platform = sanitizeText(payload.platform || "endpoint", 48);
    const rxMbps = Number(clamp(payload.rxMbps, 0, 100_000).toFixed(3));
    const txMbps = Number(clamp(payload.txMbps, 0, 100_000).toFixed(3));
    const pps = isFiniteNonNeg(payload.pps) ? Math.round(clamp(payload.pps, 0, 10_000_000)) : 0;
    const nowIso = new Date().toISOString();

    const rawConns = Array.isArray(payload.connections) ? payload.connections.slice(0, 100) : [];
    const established = isFiniteNonNeg(payload.establishedConns)
      ? Math.round(payload.establishedConns)
      : rawConns.filter((c) => String(c.state || "").toUpperCase() === "ESTABLISHED").length;
    const listen = isFiniteNonNeg(payload.listenConns)
      ? Math.round(payload.listenConns)
      : rawConns.filter((c) => String(c.state || "").toUpperCase() === "LISTEN").length;
    const activeConns = isFiniteNonNeg(payload.activeConns)
      ? Math.round(payload.activeConns)
      : Math.max(rawConns.length, established + listen);

    this.endpoints.set(endpointId, {
      endpointId,
      hostname,
      platform,
      type: "AGENT",
      lastSeen: nowIso,
      rxMbps,
      txMbps,
      pps,
      activeConns,
      listenConns: listen,
      establishedConns: established,
      online: true,
    });

    if (Array.isArray(payload.protocols) && payload.protocols.length > 0) {
      const protoMap = new Map<string, number>();
      for (const p of payload.protocols.slice(0, 20)) {
        if (typeof p?.protocol === "string" && isFiniteNonNeg(p?.count)) {
          const label = normalizeProtocol(p.protocol);
          protoMap.set(label, (protoMap.get(label) || 0) + Math.round(p.count));
        }
      }
      this.agentProtocolCounts.set(endpointId, protoMap);
    }

    this.pushBandwidthPoint({
      timestamp: nowIso,
      timeLabel: formatTimeLabel(nowIso),
      endpointId,
      rxMbps,
      txMbps,
      totalMbps: Number((rxMbps + txMbps).toFixed(3)),
      pps,
      activeConns,
      sourceMode: "AGENT_CONNECTED",
    });

    const beforeAnom = this.anomalies.length;
    this.evaluateEgressSpike(endpointId, hostname, txMbps, false);

    let acceptedConnections = 0;
    for (const c of rawConns) {
      if (!c || typeof c.remoteIp !== "string" || !isValidIp(c.remoteIp)) continue;
      if (!Number.isInteger(Number(c.remotePort)) || Number(c.remotePort) < 0 || Number(c.remotePort) > 65535) continue;
      const row = this.evaluateConnection(
        endpointId,
        hostname,
        {
          remoteIp: c.remoteIp,
          remotePort: Number(c.remotePort),
          protocol: String(c.protocol || "TCP"),
          state: String(c.state || "ESTABLISHED"),
          processName: c.processName,
          bytesRate: c.bytesRate,
          localIp: c.localIp,
        },
        false
      );
      this.pushTrafficRow(row);
      acceptedConnections += 1;
    }

    this.broadcastSnapshot();
    return {
      acceptedConnections,
      anomaliesTriggered: Math.max(0, this.anomalies.length - beforeAnom),
    };
  }

  public recordSpeedTest(input: {
    provider: "local" | "cloudflare";
    downloadMbps: number;
    uploadMbps: number;
    peakDownloadMbps?: number;
    peakUploadMbps?: number;
    pingMs: number;
    jitterMs: number;
  }): SpeedTestRecord {
    const nowIso = new Date().toISOString();
    const record: SpeedTestRecord = {
      id: `st_${Date.now()}`,
      timestamp: nowIso,
      provider: input.provider === "cloudflare" ? "cloudflare" : "local",
      downloadMbps: Number(clamp(input.downloadMbps, 0, 100_000).toFixed(2)),
      uploadMbps: Number(clamp(input.uploadMbps, 0, 100_000).toFixed(2)),
      peakDownloadMbps: Number(clamp(input.peakDownloadMbps ?? input.downloadMbps, 0, 100_000).toFixed(2)),
      peakUploadMbps: Number(clamp(input.peakUploadMbps ?? input.uploadMbps, 0, 100_000).toFixed(2)),
      pingMs: Number(clamp(input.pingMs, 0, 60_000).toFixed(1)),
      jitterMs: Number(clamp(input.jitterMs, 0, 60_000).toFixed(1)),
    };

    this.speedTests.unshift(record);
    if (this.speedTests.length > MAX_SPEED_TESTS) {
      this.speedTests.length = MAX_SPEED_TESTS;
    }
    this.savePersistedState();

    // Feed completed measurement into the live bandwidth ring buffer immediately
    this.pushBandwidthPoint({
      timestamp: nowIso,
      timeLabel: formatTimeLabel(nowIso),
      endpointId: HOST_ENDPOINT_ID,
      rxMbps: record.downloadMbps,
      txMbps: record.uploadMbps,
      totalMbps: Number((record.downloadMbps + record.uploadMbps).toFixed(2)),
      pps: 0,
      activeConns: this.endpoints.get(HOST_ENDPOINT_ID)?.activeConns || 1,
      sourceMode: this.hasOnlineAgent() ? "AGENT_CONNECTED" : "LIVE_HOST",
    });

    this.pushTrafficRow({
      id: `tf_st_${Date.now()}`,
      timestamp: nowIso,
      endpointId: HOST_ENDPOINT_ID,
      hostname: os.hostname() || "cybershield-host",
      sourceIp: "browser-client",
      remoteIp: record.provider === "cloudflare" ? "speed.cloudflare.com" : "local-express",
      remotePort: record.provider === "cloudflare" ? 443 : 3000,
      protocol: record.provider === "cloudflare" ? "HTTPS" : "HTTP",
      state: "COMPLETED",
      bytesRate: Math.round(((record.downloadMbps + record.uploadMbps) * 1_000_000) / 8),
      bandwidthMbps: Number(Math.max(record.downloadMbps, record.uploadMbps).toFixed(2)),
      risk: "CLEAN",
      severity: "INFO",
      anomalyScore: 0,
      eventType: `SPEED_TEST_${record.provider.toUpperCase()}`,
      notes: `↓ ${record.downloadMbps} / ↑ ${record.uploadMbps} Mbps • Ping ${record.pingMs}ms`,
    });

    this.snapshotVersion += 1;
    this.broadcastSnapshot();
    return record;
  }

  public acknowledgeAnomaly(id: string, actor: string): NetworkAnomaly | null {
    const target = this.anomalies.find((a) => a.id === id);
    if (!target) return null;
    target.acknowledged = true;
    target.acknowledgedBy = actor;
    target.acknowledgedAt = new Date().toISOString();
    this.addAudit(actor, "ANOMALY_ACKNOWLEDGE", `Acknowledged ${target.eventType} (${target.id})`);
    this.snapshotVersion += 1;
    this.broadcastSnapshot();
    return target;
  }

  public updateThresholds(partial: Partial<TelemetryThresholds>, actor: string): TelemetryThresholds {
    if (partial.egressCapMbps !== undefined && isFiniteNonNeg(partial.egressCapMbps)) {
      this.thresholds.egressCapMbps = clamp(Number(partial.egressCapMbps), 5, 10_000);
    }
    if (partial.stdDevMultiplier !== undefined && isFiniteNonNeg(partial.stdDevMultiplier)) {
      this.thresholds.stdDevMultiplier = clamp(Number(partial.stdDevMultiplier), 1, 10);
    }
    if (Array.isArray(partial.watchedPorts)) {
      const cleaned = Array.from(
        new Set(
          partial.watchedPorts
            .map(Number)
            .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
        )
      ).slice(0, 40);
      if (cleaned.length > 0) this.thresholds.watchedPorts = cleaned;
    }
    this.savePersistedState();
    this.addAudit(
      actor,
      "THRESHOLDS_UPDATED",
      `egressCap=${this.thresholds.egressCapMbps} Mbps, σ=${this.thresholds.stdDevMultiplier}, ports=${this.thresholds.watchedPorts.length}`
    );
    this.snapshotVersion += 1;
    this.broadcastSnapshot();
    return this.thresholds;
  }

  public setDemoMode(enabled: boolean, actor: string): boolean {
    this.demoMode = enabled;
    if (enabled) {
      this.demoTick = 0;
      this.emitDemoTick();
    } else {
      this.endpoints.delete("sim-replay-01");
      this.bandwidthHistory = this.bandwidthHistory.filter((p) => !p.isSimulated);
      this.trafficRows = this.trafficRows.filter((r) => !r.isSimulated);
    }
    this.addAudit(actor, "DEMO_MODE_TOGGLE", `Simulation replay ${enabled ? "enabled" : "disabled"}`);
    this.snapshotVersion += 1;
    this.broadcastSnapshot();
    return this.demoMode;
  }

  public addAudit(actor: string, action: string, details: string): void {
    const cleanActor = sanitizeText(actor, 80);
    const cleanAction = sanitizeText(action, 48);
    const cleanDetails = sanitizeText(details, 200);
    const timestamp = new Date().toISOString();
    this.auditLogs.unshift({
      id: `audit_${Date.now()}_${Math.floor(Math.random() * 1000)}`,
      timestamp,
      actor: cleanActor,
      action: cleanAction,
      details: cleanDetails,
    });
    if (this.auditLogs.length > MAX_AUDIT_LOGS) {
      this.auditLogs.length = MAX_AUDIT_LOGS;
    }
    auditLogService.record({
      actor: cleanActor,
      service: "NETWORK_TELEMETRY",
      action: cleanAction,
      severity: cleanAction.includes("DEMO") ? "MEDIUM" : "INFO",
      summary: cleanDetails,
      timestamp,
    });
  }

  private hasOnlineAgent(): boolean {
    const now = Date.now();
    for (const ep of this.endpoints.values()) {
      if (ep.type === "AGENT" && now - Date.parse(ep.lastSeen) < AGENT_ONLINE_TTL_MS) {
        return true;
      }
    }
    return false;
  }

  public getSnapshot(opts?: { window?: string; endpointId?: string; includeProcessNames?: boolean }) {
    const now = Date.now();
    const windowStr = opts?.window || "15m";
    const windowMs = windowStr === "5m" ? 5 * 60_000 : windowStr === "1h" ? 60 * 60_000 : 15 * 60_000;
    const cutoff = now - windowMs;
    const endpointId = opts?.endpointId && opts.endpointId !== "all" ? opts.endpointId : "all";
    const includeProcessNames = Boolean(opts?.includeProcessNames);

    const endpointsList = Array.from(this.endpoints.values()).map((ep) => ({
      ...ep,
      online: ep.type === "HOST" || ep.type === "SIMULATION" || now - Date.parse(ep.lastSeen) < AGENT_ONLINE_TTL_MS,
    }));

    const filteredHistory = this.bandwidthHistory.filter((p) => {
      const t = Date.parse(p.timestamp) || 0;
      return t >= cutoff && (endpointId === "all" || p.endpointId === endpointId);
    });

    const filteredTraffic = this.trafficRows
      .filter((r) => endpointId === "all" || r.endpointId === endpointId)
      .slice(0, 150)
      .map((r) => (includeProcessNames ? r : { ...r, processName: undefined }));

    const filteredAnomalies = this.anomalies.filter(
      (a) => endpointId === "all" || a.endpointId === endpointId
    );

    const latestPoint = filteredHistory[filteredHistory.length - 1];
    let peakMbps = 0;
    let peakAt: string | null = null;
    for (const pt of filteredHistory) {
      if (pt.totalMbps > peakMbps) {
        peakMbps = pt.totalMbps;
        peakAt = pt.timestamp;
      }
    }

    const activeEndpoints =
      endpointId === "all"
        ? endpointsList.filter((e) => e.online)
        : endpointsList.filter((e) => e.endpointId === endpointId);

    const activeConns = activeEndpoints.reduce((s, e) => s + e.activeConns, 0);
    const listenConns = activeEndpoints.reduce((s, e) => s + e.listenConns, 0);
    const establishedConns = activeEndpoints.reduce((s, e) => s + e.establishedConns, 0);

    const combinedProtoCounts = new Map<string, number>();
    if (endpointId === "all" || endpointId === HOST_ENDPOINT_ID) {
      for (const [k, v] of this.hostProtocolCounts.entries()) {
        combinedProtoCounts.set(k, (combinedProtoCounts.get(k) || 0) + v);
      }
    }
    for (const [epId, map] of this.agentProtocolCounts.entries()) {
      if (endpointId !== "all" && epId !== endpointId) continue;
      for (const [k, v] of map.entries()) {
        combinedProtoCounts.set(k, (combinedProtoCounts.get(k) || 0) + v);
      }
    }

    let sourceMode: TelemetrySourceMode = "SPEED_TEST_ONLY";
    if (this.demoMode) sourceMode = "SIMULATION_DEMO";
    else if (this.hasOnlineAgent()) sourceMode = "AGENT_CONNECTED";
    else if (latestPoint && (latestPoint.rxMbps > 0 || latestPoint.txMbps > 0 || activeConns > 0)) {
      sourceMode = "LIVE_HOST";
    }

    const unackAnomalies = filteredAnomalies.filter((a) => !a.acknowledged).length;

    return {
      snapshotVersion: this.snapshotVersion,
      summary: {
        activeConns,
        listenConns,
        establishedConns,
        currentMbps: latestPoint ? Number(latestPoint.totalMbps.toFixed(2)) : 0,
        peakMbps: Number(peakMbps.toFixed(2)),
        peakAt,
        ingressMbps: latestPoint ? Number(latestPoint.rxMbps.toFixed(2)) : 0,
        egressMbps: latestPoint ? Number(latestPoint.txMbps.toFixed(2)) : 0,
        pps: latestPoint ? latestPoint.pps : 0,
        anomaliesDetected: unackAnomalies,
        sourceMode,
        demoMode: this.demoMode,
        lastUpdated: latestPoint?.timestamp || new Date().toISOString(),
        // Back-compat aliases for existing UI consumers
        activeConnections: activeConns,
        currentBandwidthMbps: latestPoint ? Number(latestPoint.totalMbps.toFixed(2)) : 0,
        peakBandwidthMbps: Number(peakMbps.toFixed(2)),
      },
      thresholds: this.thresholds,
      endpoints: endpointsList,
      bandwidthHistory: filteredHistory,
      protocols: computeProtocolPercentages(combinedProtoCounts),
      recentTraffic: filteredTraffic,
      anomalies: filteredAnomalies.slice(0, 60),
      speedTests: this.speedTests.slice(0, 10),
      torListStatus: this.torListStatus,
      auditLogs: this.auditLogs.slice(0, 20),
    };
  }

  public verifyIngestKey(providedKey: string | undefined): boolean {
    const expected = (process.env.TELEMETRY_INGEST_KEY || "").trim();
    if (!expected || !providedKey) return false;
    const a = Buffer.from(providedKey.trim(), "utf8");
    const b = Buffer.from(expected, "utf8");
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  public subscribe(listener: (snapshot: any) => void): () => void {
    this.subscribers.add(listener);
    return () => {
      this.subscribers.delete(listener);
    };
  }

  public getSnapshotVersion(): number {
    return this.snapshotVersion;
  }

  private broadcastSnapshot(force = false): void {
    if (this.subscribers.size === 0) return;
    if (!force && this.snapshotVersion === this.lastBroadcastVersion) return;
    const now = Date.now();
    if (!force && now - this.lastBroadcastAt < SSE_BROADCAST_MIN_MS) return;
    this.lastBroadcastAt = now;
    this.lastBroadcastVersion = this.snapshotVersion;
    const publicSnapshot = this.getSnapshot({ window: "15m", endpointId: "all", includeProcessNames: false });
    for (const cb of this.subscribers) {
      try {
        cb(publicSnapshot);
      } catch {
        // Ignore broken listener
      }
    }
  }
}
