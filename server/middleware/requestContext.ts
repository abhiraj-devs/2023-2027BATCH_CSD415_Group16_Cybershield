import crypto from "crypto";
import type express from "express";

export type RequestErrorClass = "4xx" | "5xx";

export interface RecordedRequestError {
  id: string;
  requestId: string;
  timestamp: string;
  method: string;
  path: string;
  statusCode: number;
  statusClass: RequestErrorClass;
  durationMs: number;
  actorEmail?: string;
  actorRole?: string;
  errorCode?: string;
  message: string;
  stackPreview?: string;
}

export interface RouteTelemetrySummary {
  route: string;
  count: number;
  errorCount: number;
  p95Ms: number;
  avgMs: number;
}

export interface RequestTelemetrySnapshot {
  totalRequests: number;
  statusBreakdown: {
    s2xx: number;
    s3xx: number;
    s4xx: number;
    s429: number;
    s5xx: number;
  };
  latencyP50Ms: number;
  latencyP95Ms: number;
  recent5xxCount: number;
  recent4xxCount: number;
  topRoutes: RouteTelemetrySummary[];
}

export interface RequestWithContext extends express.Request {
  requestId?: string;
  verifiedActor?: {
    email?: string | null;
    rbacRole?: string;
  };
}

const MAX_RECORDED_ERRORS = 200;
const MAX_LATENCY_SAMPLES = 500;
const MAX_TRACKED_ROUTES = 120;
const SAFE_REQUEST_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;

const SENSITIVE_QUERY_KEYS = new Set([
  "key",
  "apikey",
  "api_key",
  "token",
  "access_token",
  "id_token",
  "secret",
  "password",
  "passwd",
  "auth",
  "authorization",
  "signature",
  "sig",
  "webhook",
  "webhookurl",
]);

export function sanitizeRequestId(rawHeader: unknown): string {
  const candidate = String(rawHeader ?? "").trim();
  if (candidate && SAFE_REQUEST_ID_RE.test(candidate)) {
    return candidate;
  }
  return `req_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}

export function sanitizeRoutePath(rawUrl: unknown): string {
  const raw = String(rawUrl || "/").trim() || "/";
  const qIdx = raw.indexOf("?");
  if (qIdx === -1) return raw.slice(0, 180);

  const basePath = raw.slice(0, qIdx).slice(0, 140);
  const queryStr = raw.slice(qIdx + 1);
  try {
    const params = new URLSearchParams(queryStr);
    const cleaned = new URLSearchParams();
    for (const [k, v] of params.entries()) {
      if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase())) {
        cleaned.append(k, "[REDACTED]");
      } else {
        cleaned.append(k, v.slice(0, 60));
      }
    }
    const qs = cleaned.toString();
    return qs ? `${basePath}?${qs}`.slice(0, 180) : basePath;
  } catch {
    return basePath;
  }
}

export function redactSensitiveText(rawText: unknown, maxLen = 400): string {
  const text = String(rawText ?? "")
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]")
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, "[REDACTED_GOOGLE_KEY]")
    .replace(/https:\/\/(?:hooks\.slack\.com|[\w.-]*discord(?:app)?\.com\/api\/webhooks)\/[^\s"'`]+/gi, "[REDACTED_WEBHOOK_URL]")
    .replace(/(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*[^\s,;}"']+/gi, "$1=[REDACTED]")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, " ")
    .trim();
  return text.slice(0, maxLen);
}

export function getRequestId(req?: express.Request | null): string {
  const id = (req as RequestWithContext | null | undefined)?.requestId;
  return id && typeof id === "string" ? id : "internal";
}

function computePercentile(sortedAsc: number[], pct: number): number {
  if (sortedAsc.length === 0) return 0;
  const idx = Math.min(
    sortedAsc.length - 1,
    Math.max(0, Math.ceil((pct / 100) * sortedAsc.length) - 1)
  );
  return Math.round(sortedAsc[idx]);
}

export class RequestContextTracker {
  private totalRequests = 0;
  private statusBreakdown = {
    s2xx: 0,
    s3xx: 0,
    s4xx: 0,
    s429: 0,
    s5xx: 0,
  };
  private latencySamples: number[] = [];
  private readonly routeStats = new Map<
    string,
    { count: number; errorCount: number; durations: number[] }
  >();
  private readonly recordedErrors: RecordedRequestError[] = [];

  public createMiddleware(): express.RequestHandler {
    return (req, res, next) => {
      const requestId = sanitizeRequestId(req.headers["x-request-id"]);
      (req as RequestWithContext).requestId = requestId;
      res.setHeader("X-Request-Id", requestId);

      const startNs = process.hrtime.bigint();
      let recordedExplicitly = false;
      (req as RequestWithContext & { _csMarkErrorRecorded?: () => void })._csMarkErrorRecorded = () => {
        recordedExplicitly = true;
      };

      res.on("finish", () => {
        const durationMs = Math.max(0, Number(process.hrtime.bigint() - startNs) / 1_000_000);
        const rawPath = String(req.originalUrl || req.path || "/");
        const isApi = rawPath.startsWith("/api") || String(req.path || "").startsWith("/api");
        if (!isApi) return;

        this.totalRequests += 1;
        const code = Number(res.statusCode || 200);
        if (code >= 500) this.statusBreakdown.s5xx += 1;
        else if (code === 429) {
          this.statusBreakdown.s429 += 1;
          this.statusBreakdown.s4xx += 1;
        } else if (code >= 400) this.statusBreakdown.s4xx += 1;
        else if (code >= 300) this.statusBreakdown.s3xx += 1;
        else this.statusBreakdown.s2xx += 1;

        this.latencySamples.push(durationMs);
        if (this.latencySamples.length > MAX_LATENCY_SAMPLES) {
          this.latencySamples.shift();
        }

        const routeKey = `${String(req.method || "GET").toUpperCase()} ${sanitizeRoutePath(req.path || rawPath).split("?")[0]}`;
        let routeStat = this.routeStats.get(routeKey);
        if (!routeStat) {
          if (this.routeStats.size >= MAX_TRACKED_ROUTES) {
            const firstKey = this.routeStats.keys().next().value;
            if (firstKey) this.routeStats.delete(firstKey);
          }
          routeStat = { count: 0, errorCount: 0, durations: [] };
          this.routeStats.set(routeKey, routeStat);
        }
        routeStat.count += 1;
        if (code >= 400) routeStat.errorCount += 1;
        routeStat.durations.push(durationMs);
        if (routeStat.durations.length > 60) {
          routeStat.durations.shift();
        }

        if (code >= 400 && !recordedExplicitly) {
          const actor = (req as RequestWithContext).verifiedActor;
          this.recordError({
            requestId,
            method: req.method,
            path: rawPath,
            statusCode: code,
            durationMs: Math.round(durationMs),
            actorEmail: actor?.email || undefined,
            actorRole: actor?.rbacRole || undefined,
            errorCode: code === 429 ? "RATE_LIMITED" : code === 401 ? "UNAUTHORIZED" : code === 403 ? "FORBIDDEN" : `HTTP_${code}`,
            message: `HTTP ${code} on ${req.method} ${sanitizeRoutePath(req.path || rawPath)} (${Math.round(durationMs)}ms)`,
          });
        }
      });

      next();
    };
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
  }): RecordedRequestError {
    const statusCode = Number(input.statusCode || 500);
    const statusClass: RequestErrorClass = statusCode >= 500 ? "5xx" : "4xx";
    const reqId = input.requestId || "internal";

    // Avoid duplicate error row for same requestId if error middleware + finish both fired
    const existing = this.recordedErrors.find(
      (e) => e.requestId === reqId && reqId !== "internal" && e.statusCode === statusCode
    );
    if (existing) {
      existing.message = redactSensitiveText(input.message || existing.message, 320);
      if (input.errorCode) existing.errorCode = String(input.errorCode).slice(0, 64);
      if (statusClass === "5xx" && input.stack && !existing.stackPreview) {
        existing.stackPreview = redactSensitiveText(input.stack, 420);
      }
      return existing;
    }

    const entry: RecordedRequestError = {
      id: `err_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      requestId: reqId,
      timestamp: new Date().toISOString(),
      method: String(input.method || "GET").toUpperCase().slice(0, 12),
      path: sanitizeRoutePath(input.path),
      statusCode,
      statusClass,
      durationMs: Math.max(0, Math.round(Number(input.durationMs) || 0)),
      actorEmail: input.actorEmail ? String(input.actorEmail).slice(0, 160) : undefined,
      actorRole: input.actorRole ? String(input.actorRole).slice(0, 40) : undefined,
      errorCode: input.errorCode ? String(input.errorCode).slice(0, 64) : undefined,
      message: redactSensitiveText(input.message || "Unexpected server error", 320),
      stackPreview:
        statusClass === "5xx" && input.stack
          ? redactSensitiveText(input.stack.split("\n").slice(0, 4).join(" | "), 420)
          : undefined,
    };

    this.recordedErrors.unshift(entry);
    if (this.recordedErrors.length > MAX_RECORDED_ERRORS) {
      this.recordedErrors.length = MAX_RECORDED_ERRORS;
    }
    return entry;
  }

  public getTelemetrySnapshot(): RequestTelemetrySnapshot {
    const sorted = [...this.latencySamples].sort((a, b) => a - b);
    const topRoutes: RouteTelemetrySummary[] = Array.from(this.routeStats.entries())
      .map(([route, s]) => {
        const dSorted = [...s.durations].sort((a, b) => a - b);
        const sum = s.durations.reduce((acc, v) => acc + v, 0);
        return {
          route,
          count: s.count,
          errorCount: s.errorCount,
          p95Ms: computePercentile(dSorted, 95),
          avgMs: s.durations.length > 0 ? Math.round(sum / s.durations.length) : 0,
        };
      })
      .sort((a, b) => b.errorCount - a.errorCount || b.p95Ms - a.p95Ms || b.count - a.count)
      .slice(0, 8);

    const recent5xxCount = this.recordedErrors.filter((e) => e.statusCode >= 500).length;
    const recent4xxCount = this.recordedErrors.filter((e) => e.statusCode >= 400 && e.statusCode < 500).length;

    return {
      totalRequests: this.totalRequests,
      statusBreakdown: { ...this.statusBreakdown },
      latencyP50Ms: computePercentile(sorted, 50),
      latencyP95Ms: computePercentile(sorted, 95),
      recent5xxCount,
      recent4xxCount,
      topRoutes,
    };
  }

  public queryErrors(options: {
    statusClass?: "all" | "4xx" | "5xx";
    search?: string;
    limit?: number;
    cursor?: number;
  } = {}): { entries: RecordedRequestError[]; total: number; nextCursor: number | null } {
    const statusClass = options.statusClass || "all";
    const search = options.search?.trim().toLowerCase();
    const limit = Math.min(Math.max(1, Number(options.limit) || 50), MAX_RECORDED_ERRORS);
    const offset = Math.max(0, Number(options.cursor) || 0);

    const filtered = this.recordedErrors.filter((e) => {
      if (statusClass !== "all" && e.statusClass !== statusClass) return false;
      if (search) {
        const hay = `${e.requestId} ${e.method} ${e.path} ${e.statusCode} ${e.errorCode || ""} ${e.message} ${e.actorEmail || ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    const sliced = filtered.slice(offset, offset + limit);
    const nextCursor = offset + sliced.length < filtered.length ? offset + sliced.length : null;
    return { entries: sliced, total: filtered.length, nextCursor };
  }
}

export const requestContextTracker = new RequestContextTracker();
