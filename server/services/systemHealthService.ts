import fs from "fs";
import path from "path";
import { spawnSync } from "child_process";
import type express from "express";
import axios from "axios";
import { GoogleGenAI } from "@google/genai";
import {
  RecordedRequestError,
  RequestContextTracker,
  RequestTelemetrySnapshot,
  requestContextTracker,
} from "../middleware/requestContext";

export type ServiceHealthState =
  | "OPERATIONAL"
  | "CONFIGURED"
  | "DEGRADED"
  | "UNCONFIGURED"
  | "DOWN";

export type DependencyProbeMode = "LOCAL" | "PASSIVE_CACHED" | "LIVE_PROBE";

export interface SubsystemHealthItem {
  id: string;
  name: string;
  status: ServiceHealthState;
  latencyMs: number | null;
  probeMode: DependencyProbeMode;
  lastProbedAt: string | null;
  cooldownRemainingSec: number;
  detail: string;
  checkedAt: string;
  metadata?: Record<string, unknown>;
}

export type RecordedErrorEvent = RecordedRequestError;

export interface SystemHealthSnapshot {
  checkedAt: string;
  lastProbedAt: string | null;
  overallStatus: "OPERATIONAL" | "DEGRADED" | "DOWN";
  uptimeSec: number;
  port: number;
  nodeEnv: string;
  memoryRssMb: number;
  heapUsedMb: number;
  heapTotalMb: number;
  nodeVersion: string;
  storageDurability: {
    mode: "LOCAL_DISK" | "CLOUD_PERSISTED";
    label: string;
    ephemeralWarning: string;
  };
  totalRequests: number;
  recentErrorsCount: number; // 5xx count
  recent4xxCount: number;
  telemetry: RequestTelemetrySnapshot;
  services: SubsystemHealthItem[];
  recentErrors: RecordedErrorEvent[];
}

export interface HealthDependencyInputs {
  aiStatus: {
    configured: boolean;
    status?: string;
    mode?: string;
    model?: string;
    lastCallAt?: string | null;
    lastError?: string | null;
    totalCalls?: number;
  };
  malwareStatus: {
    vtConfigured: boolean;
    cooldownActive: boolean;
    cooldownSec?: number;
    malwareBazaarConfigured: boolean;
    quota?: { remaining?: number; limit?: number; windowResetSec?: number };
  };
  pipelineStatus: {
    enabled: boolean;
    isRunning?: boolean;
    intervalMinutes?: number;
    totalCycles?: number;
    lastCycleAt?: string | null;
    feeds: Array<{
      id: string;
      name?: string;
      status: string;
      mode: string;
      lastRun?: string | null;
      lastLatencyMs?: number | null;
      ingestedCount?: number;
      totalIngested?: number;
      lastError?: string | null;
    }>;
  };
  telemetryStatus: {
    mode?: string;
    totalEvents?: number;
    activeAlerts?: number;
    lastEventAt?: string | null;
    activeEndpoints?: number;
  };
  mlStatus?: {
    version?: string;
    featuresCount?: number;
    predictionsServed?: number;
    consistency?: {
      status?: string;
      pythonRuntimeAvailable?: boolean;
      consistent?: boolean;
      matchedFeatureChecks?: number;
      totalFeatureChecks?: number;
    };
  };
  rateLimitStats?: {
    activeBuckets: number;
    recent429Count: number;
    readLimitPerMin: number;
    expensiveLimitPerMin: number;
  };
  phishGuardUrl: string;
  emailRenderUrl: string;
  forceRefresh?: boolean;
}

interface ProbeCacheEntry {
  status: ServiceHealthState;
  latencyMs: number | null;
  detail: string;
  probedAt: string;
  probedAtMs: number;
  metadata?: Record<string, unknown>;
}

const PROBE_COOLDOWN_MS = 30_000;
const EXTERNAL_PROBE_TARGETS = new Set([
  "firebase_auth",
  "cloud_firestore",
  "gemini_api",
  "virustotal_api",
  "malware_bazaar_feed",
  "phishguard_api",
  "email_render_api",
]);

function readFirebaseProjectConfig(): { projectId: string; databaseId: string } {
  const envProj = (process.env.FIREBASE_PROJECT_ID || process.env.VITE_FIREBASE_PROJECT_ID || "").trim();
  const envDb = (process.env.FIRESTORE_DATABASE_ID || "").trim();
  try {
    const cfgPath = path.resolve(process.cwd(), "src", "services", "fallback-firebase-config.json");
    if (fs.existsSync(cfgPath)) {
      const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
      return {
        projectId: envProj || String(parsed?.projectId || "zesty-clover-c3jwj").trim(),
        databaseId: envDb || String(parsed?.firestoreDatabaseId || "(default)").trim(),
      };
    }
  } catch {
    // Fallback below
  }
  return {
    projectId: envProj || "zesty-clover-c3jwj",
    databaseId: envDb || "(default)",
  };
}

async function measureEventLoopLagMs(): Promise<number> {
  const startNs = process.hrtime.bigint();
  await new Promise<void>((resolve) => setImmediate(resolve));
  const lagMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
  return Number(lagMs.toFixed(2));
}

export class SystemHealthService {
  private readonly tracker: RequestContextTracker;
  private readonly probeCache = new Map<string, ProbeCacheEntry>();
  private readonly cooldownUntil = new Map<string, number>();
  private readonly inFlightProbes = new Map<string, Promise<void>>();
  private lastProbedAt: string | null = null;

  constructor(tracker?: RequestContextTracker) {
    this.tracker = tracker ?? new RequestContextTracker();
  }

  public getTracker(): RequestContextTracker {
    return this.tracker;
  }

  public createRequestCorrelationMiddleware(): express.RequestHandler {
    return this.tracker.createMiddleware();
  }

  public recordError(input: {
    requestId?: string;
    method: string;
    path: string;
    statusCode: number;
    durationMs?: number;
    actorEmail?: string;
    actorRole?: string;
    errorCode?: string;
    message: string;
    stack?: string;
  }): RecordedErrorEvent {
    return this.tracker.recordError(input);
  }

  private async probeHttpTarget(
    url: string,
    timeoutMs = 3000
  ): Promise<{ ok: boolean; status: number | null; latencyMs: number; error?: string }> {
    const started = Date.now();
    try {
      const resp = await axios.get(url, {
        timeout: timeoutMs,
        maxRedirects: 2,
        validateStatus: () => true,
      });
      return {
        ok: resp.status >= 200 && resp.status < 500,
        status: resp.status,
        latencyMs: Date.now() - started,
      };
    } catch (err: any) {
      return {
        ok: false,
        status: null,
        latencyMs: Date.now() - started,
        error: err?.message || "Probe failed",
      };
    }
  }

  private async executeTargetProbe(
    targetId: string,
    deps: HealthDependencyInputs
  ): Promise<void> {
    const nowIso = new Date().toISOString();
    const nowMs = Date.now();

    if (targetId === "firebase_auth") {
      const r = await this.probeHttpTarget(
        "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com",
        3000
      );
      this.probeCache.set(targetId, {
        status: r.ok ? "OPERATIONAL" : "DOWN",
        latencyMs: r.latencyMs,
        detail: r.ok
          ? `JWKS certificate verification online (HTTP ${r.status})`
          : `JWKS endpoint unreachable (${r.error || `HTTP ${r.status ?? "err"}`})`,
        probedAt: nowIso,
        probedAtMs: nowMs,
      });
      return;
    }

    if (targetId === "cloud_firestore") {
      const cfg = readFirebaseProjectConfig();
      const restUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
        cfg.projectId
      )}/databases/${encodeURIComponent(cfg.databaseId)}/documents/users?pageSize=1`;
      const started = Date.now();
      try {
        const resp = await axios.get(restUrl, {
          timeout: 3000,
          maxRedirects: 0,
          validateStatus: () => true,
        });
        const latencyMs = Date.now() - started;
        const reachable = resp.status === 200 || resp.status === 401 || resp.status === 403;
        this.probeCache.set(targetId, {
          status: reachable ? "OPERATIONAL" : "DEGRADED",
          latencyMs,
          detail: reachable
            ? `Firestore REST reachable (${cfg.projectId} · HTTP ${resp.status}; client sync + local fallback)`
            : `Firestore returned HTTP ${resp.status} — Offline Fallback Active`,
          probedAt: nowIso,
          probedAtMs: nowMs,
          metadata: { projectId: cfg.projectId, databaseId: cfg.databaseId, httpStatus: resp.status },
        });
      } catch (err: any) {
        this.probeCache.set(targetId, {
          status: "DEGRADED",
          latencyMs: Date.now() - started,
          detail: `Offline Fallback Active (${err?.message || "Firestore unreachable"})`,
          probedAt: nowIso,
          probedAtMs: nowMs,
          metadata: { projectId: cfg.projectId, databaseId: cfg.databaseId },
        });
      }
      return;
    }

    if (targetId === "gemini_api") {
      const apiKey = (process.env.GEMINI_API_KEY || "").trim();
      if (!apiKey || /MY_GEMINI_API_KEY|YOUR_.*KEY/i.test(apiKey)) {
        this.probeCache.set(targetId, {
          status: "UNCONFIGURED",
          latencyMs: null,
          detail: "GEMINI_API_KEY not set — deterministic fallback active",
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
        return;
      }
      const started = Date.now();
      try {
        const ai = new GoogleGenAI({
          apiKey,
          httpOptions: { headers: { "User-Agent": "aistudio-build" } },
        });
        const modelName = deps.aiStatus.model || "gemini-helium";
        await Promise.race([
          ai.models.generateContent({
            model: modelName,
            contents: "ping",
            config: { maxOutputTokens: 4, temperature: 0 },
          }),
          new Promise<never>((_, rej) => setTimeout(() => rej(new Error("Gemini probe timeout (3.5s)")), 3500)),
        ]);
        const latencyMs = Date.now() - started;
        this.probeCache.set(targetId, {
          status: "OPERATIONAL",
          latencyMs,
          detail: `Live model check succeeded (${modelName}, ${latencyMs}ms)`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
      } catch (err: any) {
        const msg = String(err?.message || "Gemini check failed");
        const isQuotaOrRate = /429|quota|rate/i.test(msg);
        this.probeCache.set(targetId, {
          status: isQuotaOrRate ? "DEGRADED" : "DOWN",
          latencyMs: Date.now() - started,
          detail: `${isQuotaOrRate ? "Quota/rate-limited" : "Probe error"}: ${msg.slice(0, 140)}`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
      }
      return;
    }

    if (targetId === "virustotal_api") {
      const vtKey = (process.env.VIRUSTOTAL_API_KEY || "").trim();
      if (!vtKey) {
        this.probeCache.set(targetId, {
          status: "UNCONFIGURED",
          latencyMs: null,
          detail: "VIRUSTOTAL_API_KEY not set — local IOC & PE static forensics active",
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
        return;
      }
      if (deps.malwareStatus.cooldownActive) {
        this.probeCache.set(targetId, {
          status: "DEGRADED",
          latencyMs: null,
          detail: `VirusTotal rate-limit cooldown active (${deps.malwareStatus.cooldownSec ?? 60}s remaining)`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
        return;
      }
      const started = Date.now();
      try {
        const eicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        const resp = await axios.get(`https://www.virustotal.com/api/v3/files/${eicarSha256}`, {
          headers: { "x-apikey": vtKey },
          timeout: 3000,
          validateStatus: () => true,
        });
        const latencyMs = Date.now() - started;
        const ok = resp.status === 200;
        this.probeCache.set(targetId, {
          status: ok ? "OPERATIONAL" : resp.status === 429 ? "DEGRADED" : "DOWN",
          latencyMs,
          detail: ok
            ? `VirusTotal v3 lookup verified (HTTP 200, ${latencyMs}ms)`
            : `VirusTotal returned HTTP ${resp.status}`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
      } catch (err: any) {
        this.probeCache.set(targetId, {
          status: "DOWN",
          latencyMs: Date.now() - started,
          detail: `VirusTotal unreachable (${err?.message || "network error"})`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
      }
      return;
    }

    if (targetId === "malware_bazaar_feed") {
      const authKey = (process.env.URLHAUS_AUTH_KEY || "").trim();
      if (!authKey) {
        this.probeCache.set(targetId, {
          status: "UNCONFIGURED",
          latencyMs: null,
          detail: "URLHAUS_AUTH_KEY not set — MalwareBazaar/URLhaus gated lookups standby",
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
        return;
      }
      const started = Date.now();
      try {
        const body = new URLSearchParams({
          query: "get_info",
          hash: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        }).toString();
        const resp = await axios.post("https://mb-api.abuse.ch/api/v1/", body, {
          headers: {
            "Auth-Key": authKey,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          timeout: 3000,
          validateStatus: () => true,
        });
        const latencyMs = Date.now() - started;
        const ok = resp.status >= 200 && resp.status < 400;
        this.probeCache.set(targetId, {
          status: ok ? "OPERATIONAL" : resp.status === 429 ? "DEGRADED" : "DOWN",
          latencyMs,
          detail: ok
            ? `abuse.ch MalwareBazaar probe verified (HTTP ${resp.status}, ${latencyMs}ms)`
            : `abuse.ch returned HTTP ${resp.status}`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
      } catch (err: any) {
        this.probeCache.set(targetId, {
          status: "DOWN",
          latencyMs: Date.now() - started,
          detail: `MalwareBazaar probe failed (${err?.message || "timeout"})`,
          probedAt: nowIso,
          probedAtMs: nowMs,
        });
      }
      return;
    }

    if (targetId === "phishguard_api") {
      const r = await this.probeHttpTarget(deps.phishGuardUrl, 3000);
      this.probeCache.set(targetId, {
        status: r.ok ? "OPERATIONAL" : "DEGRADED",
        latencyMs: r.latencyMs,
        detail: r.ok
          ? `Cloud PhishGuard responsive (HTTP ${r.status}, ${r.latencyMs}ms)`
          : `Cloud instance sleeping/unreachable (${r.error || `HTTP ${r.status ?? "err"}`}) — Local 51-tree RF fallback active`,
        probedAt: nowIso,
        probedAtMs: nowMs,
      });
      return;
    }

    if (targetId === "email_render_api") {
      const base = deps.emailRenderUrl.replace(/\/api\/analyze-email$/, "/");
      const r = await this.probeHttpTarget(base, 3000);
      this.probeCache.set(targetId, {
        status: r.ok ? "OPERATIONAL" : "DEGRADED",
        latencyMs: r.latencyMs,
        detail: r.ok
          ? `Email Render API responsive (HTTP ${r.status}, ${r.latencyMs}ms)`
          : `Cloud instance sleeping/unreachable (${r.error || `HTTP ${r.status ?? "err"}`}) — Local MIME/SPF/DKIM/DMARC analyzer active`,
        probedAt: nowIso,
        probedAtMs: nowMs,
      });
      return;
    }

    if (targetId === "python_ml_runtime") {
      const started = Date.now();
      const pyCheck = spawnSync("python3", ["--version"], { encoding: "utf8", timeout: 2500 });
      const latencyMs = Date.now() - started;
      const pyOk = pyCheck.status === 0;
      const pyVer = (pyCheck.stdout || pyCheck.stderr || "").trim();
      const parityOk = deps.mlStatus?.consistency?.consistent !== false;
      this.probeCache.set(targetId, {
        status: pyOk && parityOk ? "OPERATIONAL" : "DEGRADED",
        latencyMs,
        detail: pyOk
          ? `${pyVer || "python3"} online · Model ${deps.mlStatus?.version || "rf-51"} · Parity ${
              parityOk ? "100% matched" : "MISMATCH"
            }`
          : `python3 runtime unavailable — precomputed TypeScript RF parity artifact active`,
        probedAt: nowIso,
        probedAtMs: nowMs,
        metadata: {
          pythonVersion: pyVer || null,
          modelVersion: deps.mlStatus?.version || null,
          parityOk,
        },
      });
    }
  }

  public async probeDependencies(
    target: string,
    deps: HealthDependencyInputs
  ): Promise<SystemHealthSnapshot> {
    const cleanTarget = String(target || "all").trim() || "all";
    const now = Date.now();
    const cooldownKey = cleanTarget === "all" ? "__ALL__" : cleanTarget;
    const until = this.cooldownUntil.get(cooldownKey) || 0;
    if (now < until) {
      const retryAfterSec = Math.max(1, Math.ceil((until - now) / 1000));
      throw Object.assign(
        new Error(`Live probe cooldown active for ${cleanTarget} — retry in ${retryAfterSec}s.`),
        { statusCode: 429, retryAfterSec, code: "PROBE_COOLDOWN" }
      );
    }

    const targetsToProbe =
      cleanTarget === "all"
        ? [...Array.from(EXTERNAL_PROBE_TARGETS), "python_ml_runtime"]
        : [...EXTERNAL_PROBE_TARGETS, "python_ml_runtime"].includes(cleanTarget)
        ? [cleanTarget]
        : [];

    if (cleanTarget !== "all" && targetsToProbe.length === 0) {
      // Local-only targets refresh passive overview immediately
      return this.getPassiveOverview(deps);
    }

    this.cooldownUntil.set(cooldownKey, now + PROBE_COOLDOWN_MS);
    await Promise.all(
      targetsToProbe.map((t) => {
        let inflight = this.inFlightProbes.get(t);
        if (!inflight) {
          inflight = this.executeTargetProbe(t, deps).finally(() => {
            this.inFlightProbes.delete(t);
          });
          this.inFlightProbes.set(t, inflight);
        }
        return inflight;
      })
    );

    this.lastProbedAt = new Date().toISOString();
    return this.getPassiveOverview(deps);
  }

  public async getPassiveOverview(deps: HealthDependencyInputs): Promise<SystemHealthSnapshot> {
    const checkedAt = new Date().toISOString();
    const nowMs = Date.now();
    const eventLoopLagMs = await measureEventLoopLagMs();
    const telemetry = this.tracker.getTelemetrySnapshot();
    const mem = process.memoryUsage();
    const port = Number(process.env.PORT || 3000);

    const getCooldownSec = (id: string) => {
      const allUntil = this.cooldownUntil.get("__ALL__") || 0;
      const singleUntil = this.cooldownUntil.get(id) || 0;
      const remMs = Math.max(0, Math.max(allUntil, singleUntil) - nowMs);
      return Math.ceil(remMs / 1000);
    };

    const cachedOrPassive = (
      id: string,
      name: string,
      configured: boolean,
      fallbackStatus: ServiceHealthState,
      fallbackDetail: string
    ): SubsystemHealthItem => {
      const cached = this.probeCache.get(id);
      if (cached) {
        return {
          id,
          name,
          status: cached.status,
          latencyMs: cached.latencyMs,
          probeMode: "LIVE_PROBE",
          lastProbedAt: cached.probedAt,
          cooldownRemainingSec: getCooldownSec(id),
          detail: cached.detail,
          checkedAt,
          metadata: cached.metadata,
        };
      }
      return {
        id,
        name,
        status: configured ? fallbackStatus : "UNCONFIGURED",
        latencyMs: null,
        probeMode: "PASSIVE_CACHED",
        lastProbedAt: null,
        cooldownRemainingSec: getCooldownSec(id),
        detail: fallbackDetail,
        checkedAt,
      };
    };

    // 1. Express Backend API (local real metrics + event-loop lag)
    const expressService: SubsystemHealthItem = {
      id: "express_backend",
      name: "Express Backend API",
      status: eventLoopLagMs > 250 ? "DEGRADED" : "OPERATIONAL",
      latencyMs: eventLoopLagMs,
      probeMode: "LOCAL",
      lastProbedAt: checkedAt,
      cooldownRemainingSec: 0,
      detail: `Port ${port} · loop lag ${eventLoopLagMs}ms · p50=${telemetry.latencyP50Ms}ms p95=${telemetry.latencyP95Ms}ms · ${telemetry.totalRequests} req`,
      checkedAt,
      metadata: {
        port,
        eventLoopLagMs,
        p50Ms: telemetry.latencyP50Ms,
        p95Ms: telemetry.latencyP95Ms,
      },
    };

    // 2. Firebase Auth
    const cfg = readFirebaseProjectConfig();
    const firebaseAuthService = cachedOrPassive(
      "firebase_auth",
      "Firebase Authentication",
      Boolean(cfg.projectId),
      "CONFIGURED",
      `Project ${cfg.projectId} configured — click Probe to verify Google JWKS certs`
    );

    // 3. Cloud Firestore Persistence
    const firestoreService = cachedOrPassive(
      "cloud_firestore",
      "Cloud Firestore Persistence",
      Boolean(cfg.projectId),
      "CONFIGURED",
      `Client SDK configured (${cfg.projectId}) with offline fallback — click Probe to check REST reachability`
    );

    // 4. Gemini AI
    const geminiService = cachedOrPassive(
      "gemini_api",
      "Gemini AI Triage Engine",
      deps.aiStatus.configured,
      "CONFIGURED",
      deps.aiStatus.configured
        ? `API key loaded (${deps.aiStatus.model || "gemini"}) · ${deps.aiStatus.totalCalls ?? 0} calls served — click Probe for live ping`
        : "GEMINI_API_KEY not set — deterministic triage fallback active"
    );

    // 5. VirusTotal
    const vtPassiveStatus: ServiceHealthState = !deps.malwareStatus.vtConfigured
      ? "UNCONFIGURED"
      : deps.malwareStatus.cooldownActive
      ? "DEGRADED"
      : "CONFIGURED";
    const vtCached = this.probeCache.get("virustotal_api");
    const vtService: SubsystemHealthItem = vtCached
      ? {
          id: "virustotal_api",
          name: "VirusTotal Reputation API",
          status: deps.malwareStatus.cooldownActive ? "DEGRADED" : vtCached.status,
          latencyMs: vtCached.latencyMs,
          probeMode: "LIVE_PROBE",
          lastProbedAt: vtCached.probedAt,
          cooldownRemainingSec: getCooldownSec("virustotal_api"),
          detail: vtCached.detail,
          checkedAt,
          metadata: { quota: deps.malwareStatus.quota },
        }
      : {
          id: "virustotal_api",
          name: "VirusTotal Reputation API",
          status: vtPassiveStatus,
          latencyMs: null,
          probeMode: "PASSIVE_CACHED",
          lastProbedAt: null,
          cooldownRemainingSec: getCooldownSec("virustotal_api"),
          detail: !deps.malwareStatus.vtConfigured
            ? "VIRUSTOTAL_API_KEY not set — local IOC & PE forensics active"
            : deps.malwareStatus.cooldownActive
            ? `Rate-limit cooldown active (${deps.malwareStatus.cooldownSec ?? 60}s remaining)`
            : `API key configured (${deps.malwareStatus.quota?.remaining ?? "?"}/${deps.malwareStatus.quota?.limit ?? 4} window quota) — click Probe to verify`,
          checkedAt,
          metadata: { quota: deps.malwareStatus.quota },
        };

    // 6. MalwareBazaar / URLhaus
    const mbService = cachedOrPassive(
      "malware_bazaar_feed",
      "MalwareBazaar / URLhaus Gate",
      deps.malwareStatus.malwareBazaarConfigured,
      "CONFIGURED",
      deps.malwareStatus.malwareBazaarConfigured
        ? "URLHAUS_AUTH_KEY configured — click Probe to verify abuse.ch API"
        : "URLHAUS_AUTH_KEY not configured — abuse.ch gated lookup standby"
    );

    // 7. PhishGuard Cloud ML
    const phishGuardService = cachedOrPassive(
      "phishguard_api",
      "PhishGuard Cloud ML API",
      Boolean(deps.phishGuardUrl),
      "CONFIGURED",
      "Configured with Local 51-tree RF fallback — click Probe to test Render endpoint"
    );

    // 8. Email Render API
    const emailRenderService = cachedOrPassive(
      "email_render_api",
      "Email Phishing Render API",
      Boolean(deps.emailRenderUrl),
      "CONFIGURED",
      "Configured with Local MIME/SPF/DKIM/DMARC fallback — click Probe to test Render endpoint"
    );

    // 9. Threat Intel Feeds (never reports OPERATIONAL before first sync!)
    const liveFeeds = deps.pipelineStatus.feeds.filter((f) => f.mode === "LIVE");
    const syncedLive = liveFeeds.filter((f) => f.status === "SYNCED").length;
    const degradedLive = liveFeeds.filter((f) => f.status === "DEGRADED").length;
    const idleLive = liveFeeds.filter((f) => f.status === "IDLE").length;
    const anyNeverRun = liveFeeds.length > 0 && syncedLive === 0 && !deps.pipelineStatus.lastCycleAt;

    let feedsStatus: ServiceHealthState = "OPERATIONAL";
    let feedsDetail = `${syncedLive}/${liveFeeds.length} live feeds synced`;
    if (liveFeeds.length === 0) {
      feedsStatus = "UNCONFIGURED";
      feedsDetail = "No live threat intelligence feeds enabled";
    } else if (degradedLive === liveFeeds.length) {
      feedsStatus = "DOWN";
      feedsDetail = `All ${liveFeeds.length} live feeds failing`;
    } else if (anyNeverRun) {
      feedsStatus = "DEGRADED";
      feedsDetail = `Awaiting first sync cycle (${idleLive} live feeds idle)`;
    } else if (degradedLive > 0 || syncedLive < liveFeeds.length) {
      feedsStatus = "DEGRADED";
      feedsDetail = `${syncedLive}/${liveFeeds.length} live feeds synced (${degradedLive} degraded, ${idleLive} idle)`;
    }

    const threatIntelService: SubsystemHealthItem = {
      id: "threat_intel_feeds",
      name: "Threat Intelligence Feeds",
      status: feedsStatus,
      latencyMs: null,
      probeMode: "LOCAL",
      lastProbedAt: deps.pipelineStatus.lastCycleAt || null,
      cooldownRemainingSec: 0,
      detail: feedsDetail,
      checkedAt,
      metadata: {
        totalCycles: deps.pipelineStatus.totalCycles ?? 0,
        lastCycleAt: deps.pipelineStatus.lastCycleAt ?? null,
        feeds: deps.pipelineStatus.feeds.map((f) => ({
          id: f.id,
          name: f.name || f.id,
          mode: f.mode,
          status: f.status,
          lastRun: f.lastRun || null,
          lastLatencyMs: f.lastLatencyMs ?? null,
          ingestedCount: f.ingestedCount ?? 0,
          totalIngested: f.totalIngested ?? 0,
          lastError: f.lastError || null,
        })),
      },
    };

    // 10. Network Telemetry
    const netEvents = deps.telemetryStatus.totalEvents ?? 0;
    const netMode = deps.telemetryStatus.mode || "PASSIVE_SENSOR";
    const netActive = netEvents > 0 && netMode !== "IDLE_NO_EVENTS";
    const networkTelemetryService: SubsystemHealthItem = {
      id: "network_telemetry",
      name: "Network Telemetry Monitor",
      status: netActive ? "OPERATIONAL" : "DEGRADED",
      latencyMs: null,
      probeMode: "LOCAL",
      lastProbedAt: deps.telemetryStatus.lastEventAt || null,
      cooldownRemainingSec: 0,
      detail: netActive
        ? `${netMode} active · ${netEvents} recent events (${deps.telemetryStatus.activeEndpoints ?? 1} endpoint)`
        : "IDLE_NO_EVENTS — awaiting host/agent telemetry packets",
      checkedAt,
      metadata: {
        mode: netMode,
        totalEvents: netEvents,
        activeAlerts: deps.telemetryStatus.activeAlerts ?? 0,
      },
    };

    // 11. Python ML Runtime & 51-Tree RF Parity
    const mlCached = this.probeCache.get("python_ml_runtime");
    const parityStatus = deps.mlStatus?.consistency?.status || "PRECOMPUTED_ARTIFACT";
    const mlService: SubsystemHealthItem = mlCached
      ? {
          id: "python_ml_runtime",
          name: "Python ML Runtime & Parity",
          status: mlCached.status,
          latencyMs: mlCached.latencyMs,
          probeMode: "LIVE_PROBE",
          lastProbedAt: mlCached.probedAt,
          cooldownRemainingSec: getCooldownSec("python_ml_runtime"),
          detail: mlCached.detail,
          checkedAt,
          metadata: mlCached.metadata,
        }
      : {
          id: "python_ml_runtime",
          name: "Python ML Runtime & Parity",
          status: parityStatus === "LIVE_PYTHON3" ? "OPERATIONAL" : parityStatus === "MISMATCH" ? "DOWN" : "CONFIGURED",
          latencyMs: null,
          probeMode: "PASSIVE_CACHED",
          lastProbedAt: null,
          cooldownRemainingSec: getCooldownSec("python_ml_runtime"),
          detail: `Model ${deps.mlStatus?.version || "rf-51"} (${deps.mlStatus?.featuresCount ?? 15} features) · Parity: ${parityStatus} (${
            deps.mlStatus?.predictionsServed ?? 0
          } predictions)`,
          checkedAt,
        };

    // 12. Rate-Limit & Proxy Circuit Breaker
    const r429 = telemetry.statusBreakdown.s429 + (deps.rateLimitStats?.recent429Count ?? 0);
    const rateLimitService: SubsystemHealthItem = {
      id: "rate_limit_circuit_breaker",
      name: "Rate Limiter & Circuit Breaker",
      status: r429 > 5 ? "DEGRADED" : "OPERATIONAL",
      latencyMs: null,
      probeMode: "LOCAL",
      lastProbedAt: checkedAt,
      cooldownRemainingSec: 0,
      detail: `Read ${deps.rateLimitStats?.readLimitPerMin ?? 120}/m · Write ${
        deps.rateLimitStats?.expensiveLimitPerMin ?? 25
      }/m · ${deps.rateLimitStats?.activeBuckets ?? 0} active IP buckets · ${telemetry.statusBreakdown.s429} HTTP 429s`,
      checkedAt,
      metadata: {
        activeBuckets: deps.rateLimitStats?.activeBuckets ?? 0,
        recent429: telemetry.statusBreakdown.s429,
      },
    };

    const services: SubsystemHealthItem[] = [
      expressService,
      firebaseAuthService,
      firestoreService,
      geminiService,
      vtService,
      mbService,
      phishGuardService,
      emailRenderService,
      threatIntelService,
      networkTelemetryService,
      mlService,
      rateLimitService,
    ];

    const hasDown = services.some((s) => s.status === "DOWN");
    const hasDegraded = services.some((s) => s.status === "DEGRADED");
    const overallStatus: SystemHealthSnapshot["overallStatus"] = hasDown
      ? "DOWN"
      : hasDegraded
      ? "DEGRADED"
      : "OPERATIONAL";

    const hasFirebaseAdminCreds = Boolean(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON || process.env.GOOGLE_APPLICATION_CREDENTIALS
    );

    return {
      checkedAt,
      lastProbedAt: this.lastProbedAt,
      overallStatus,
      uptimeSec: Math.round(process.uptime()),
      port,
      nodeEnv: process.env.NODE_ENV || "development",
      memoryRssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      heapTotalMb: Number((mem.heapTotal / (1024 * 1024)).toFixed(1)),
      nodeVersion: process.version,
      storageDurability: {
        mode: hasFirebaseAdminCreds ? "CLOUD_PERSISTED" : "LOCAL_DISK",
        label: hasFirebaseAdminCreds ? "Cloud + Local Disk" : "LOCAL_DISK (EPHEMERAL)",
        ephemeralWarning: hasFirebaseAdminCreds
          ? "Server persistence synced with configured Firebase credentials."
          : "Snapshots and audit logs reside on local container disk; download .zip backups for off-host durability.",
      },
      totalRequests: telemetry.totalRequests,
      recentErrorsCount: telemetry.recent5xxCount,
      recent4xxCount: telemetry.recent4xxCount,
      telemetry,
      services,
      recentErrors: this.tracker.queryErrors({ statusClass: "all", limit: 30 }).entries,
    };
  }

  public async getHealthSnapshot(deps: HealthDependencyInputs): Promise<SystemHealthSnapshot> {
    if (deps.forceRefresh) {
      return this.probeDependencies("all", deps).catch(() => this.getPassiveOverview(deps));
    }
    return this.getPassiveOverview(deps);
  }
}

export const systemHealthService = new SystemHealthService(requestContextTracker);
