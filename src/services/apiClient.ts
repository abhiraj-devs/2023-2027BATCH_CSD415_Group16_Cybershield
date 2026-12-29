export interface CacheEntry<T = unknown> {
  data: T;
  expiresAt: number;
  cachedAt: number;
  etag?: string;
}

export interface ApiClientResult<T> {
  data: T;
  isStale: boolean;
  fromCache: boolean;
  cooldownRemainingSec: number;
}

export interface CooldownState {
  active: boolean;
  untilMs: number;
  remainingSec: number;
  failureCount: number;
  reason: string;
}

export interface ApiRequestOptions extends RequestInit {
  bypassCache?: boolean;
  ttlMs?: number;
  dedupe?: boolean;
  invalidatePrefixes?: string[];
  allowDuringCooldown?: boolean;
}

export class ApiError extends Error {
  status: number;
  isRateLimited: boolean;
  retryAfterSec: number;
  isAborted: boolean;

  constructor(
    message: string,
    opts: {
      status?: number;
      isRateLimited?: boolean;
      retryAfterSec?: number;
      isAborted?: boolean;
    } = {}
  ) {
    super(message);
    this.name = opts.isAborted ? "AbortError" : "ApiError";
    this.status = opts.status ?? 0;
    this.isRateLimited = Boolean(opts.isRateLimited);
    this.retryAfterSec = opts.retryAfterSec ?? 0;
    this.isAborted = Boolean(opts.isAborted);
  }
}

export const API_CACHE_MAX_ENTRIES = 100;
export const DEFAULT_GET_TTL_MS = 15_000;
export const BACKOFF_BASE_MS = 15_000;
export const BACKOFF_MAX_MS = 180_000;

export const ENDPOINT_TTLS: ReadonlyArray<{ match: RegExp; ttlMs: number }> = [
  { match: /^\/api\/network\/telemetry/i, ttlMs: 10_000 },
  { match: /^\/api\/network\/summary/i, ttlMs: 10_000 },
  { match: /^\/api\/network\/events/i, ttlMs: 10_000 },
  { match: /^\/api\/dashboard\/sync/i, ttlMs: 25_000 },
  { match: /^\/api\/dashboard\/stats/i, ttlMs: 15_000 },
  { match: /^\/api\/dashboard\/summary/i, ttlMs: 15_000 },
  { match: /^\/api\/threat-intel(ligence)?\/pipeline-status/i, ttlMs: 30_000 },
  { match: /^\/api\/threat-intel(ligence)?/i, ttlMs: 45_000 },
  { match: /^\/api\/malware\/status/i, ttlMs: 60_000 },
  { match: /^\/api\/malware\/scans/i, ttlMs: 20_000 },
  { match: /^\/api\/alerts/i, ttlMs: 12_000 },
  { match: /^\/api\/settings/i, ttlMs: 30_000 },
  { match: /^\/api\/ml\/performance/i, ttlMs: 60_000 },
  { match: /^\/api\/admin\/ml\/dashboard/i, ttlMs: 60_000 },
  { match: /^\/api\/admin\/overview/i, ttlMs: 15_000 },
  { match: /^\/api\/admin\/rbac/i, ttlMs: 15_000 },
  { match: /^\/api\/admin\/audit/i, ttlMs: 10_000 },
];

const RATE_LIMIT_TEXT_RE = /rate\s*exceeded|too\s*many\s*requests|rate[_\s-]*limit|quota\s*exceeded/i;

export function getEndpointTtl(url: string, overrideMs?: number): number {
  if (typeof overrideMs === "number" && Number.isFinite(overrideMs) && overrideMs >= 0) {
    return overrideMs;
  }
  const pathPart = normalizeUrl(url);
  for (const rule of ENDPOINT_TTLS) {
    if (rule.match.test(pathPart)) return rule.ttlMs;
  }
  return DEFAULT_GET_TTL_MS;
}

export function normalizeUrl(rawUrl: string): string {
  try {
    const isAbsolute = /^https?:\/\//i.test(rawUrl);
    const base = isAbsolute ? undefined : "http://localhost";
    const parsed = new URL(rawUrl, base);
    const sortedParams = new URLSearchParams();
    Array.from(parsed.searchParams.entries())
      .sort(([aKey, aVal], [bKey, bVal]) => (aKey === bKey ? aVal.localeCompare(bVal) : aKey.localeCompare(bKey)))
      .forEach(([k, v]) => sortedParams.append(k, v));
    const qs = sortedParams.toString();
    const path = parsed.pathname;
    if (isAbsolute) {
      return `${parsed.origin}${path}${qs ? `?${qs}` : ""}`;
    }
    return `${path}${qs ? `?${qs}` : ""}`;
  } catch {
    return rawUrl.trim();
  }
}

export function hashBody(body: BodyInit | null | undefined): string {
  if (!body) return "";
  const raw =
    typeof body === "string"
      ? body
      : body instanceof URLSearchParams
      ? body.toString()
      : "[binary]";
  let hash = 2166136261;
  for (let i = 0; i < raw.length; i++) {
    hash ^= raw.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16);
}

export function parseRetryAfterMs(headerValue: string | null | undefined, nowMs = Date.now()): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const sec = Number(trimmed);
    if (Number.isFinite(sec) && sec > 0) {
      return Math.min(Math.round(sec * 1000), BACKOFF_MAX_MS);
    }
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    const diff = dateMs - nowMs;
    if (diff > 0) return Math.min(diff, BACKOFF_MAX_MS);
  }
  return null;
}

export function isRateLimitError(status: number, bodyText: string): boolean {
  if (status === 429) return true;
  if (!bodyText) return false;
  return RATE_LIMIT_TEXT_RE.test(bodyText.slice(0, 400));
}

export function safeExtractMessage(status: number, rawText: string, contentType: string): {
  message: string;
  retryAfterSecFromBody: number;
  parsedJson: any | null;
} {
  let parsedJson: any | null = null;
  const trimmed = (rawText || "").trim();
  const looksJson = contentType.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[");
  if (looksJson && trimmed) {
    try {
      parsedJson = JSON.parse(trimmed);
    } catch {
      parsedJson = null;
    }
  }

  let message = `Request failed (${status})`;
  let retryAfterSecFromBody = 0;

  if (parsedJson && typeof parsedJson === "object") {
    if (typeof parsedJson.retryAfterSec === "number" && Number.isFinite(parsedJson.retryAfterSec)) {
      retryAfterSecFromBody = Math.max(0, parsedJson.retryAfterSec);
    }
    if (typeof parsedJson.error === "string" && parsedJson.error.trim()) {
      message = parsedJson.error.trim();
    } else if (parsedJson.error && typeof parsedJson.error.message === "string" && parsedJson.error.message.trim()) {
      message = parsedJson.error.message.trim();
    } else if (typeof parsedJson.message === "string" && parsedJson.message.trim()) {
      message = parsedJson.message.trim();
    }
  } else if (trimmed) {
    const plain = trimmed.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    if (plain) message = plain.slice(0, 180);
  }

  return { message, retryAfterSecFromBody, parsedJson };
}

type CooldownListener = (state: CooldownState) => void;

export interface ApiClientConfig {
  maxEntries?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
  random?: () => number;
}

const COOLDOWN_STORAGE_KEY = "cybershield_api_cooldown_v1";

export class CentralizedApiClient {
  private readonly maxEntries: number;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly persistCooldown: boolean;
  private readonly cache = new Map<string, CacheEntry<unknown>>();
  private readonly inFlight = new Map<string, Promise<ApiClientResult<unknown>>>();
  private readonly cooldownListeners = new Set<CooldownListener>();

  private cooldownUntil = 0;
  private rateLimitFailures = 0;
  private cooldownReason = "";

  constructor(config: ApiClientConfig = {}) {
    this.maxEntries = config.maxEntries ?? API_CACHE_MAX_ENTRIES;
    this.fetchImpl = config.fetchImpl ?? ((input, init) => fetch(input, init));
    this.now = config.now ?? (() => Date.now());
    this.random = config.random ?? (() => Math.random());
    this.persistCooldown = !config.fetchImpl && typeof window !== "undefined";
    this.hydrateCooldown();
  }

  private hydrateCooldown(): void {
    if (!this.persistCooldown) return;
    try {
      const raw = window.sessionStorage.getItem(COOLDOWN_STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.untilMs === "number" && parsed.untilMs > this.now()) {
        this.cooldownUntil = parsed.untilMs;
        this.rateLimitFailures = Number(parsed.failureCount) || 1;
        this.cooldownReason = typeof parsed.reason === "string" ? parsed.reason : "Rate limit exceeded";
      } else {
        window.sessionStorage.removeItem(COOLDOWN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage access errors
    }
  }

  private saveCooldown(): void {
    if (!this.persistCooldown) return;
    try {
      if (this.cooldownUntil > this.now()) {
        window.sessionStorage.setItem(
          COOLDOWN_STORAGE_KEY,
          JSON.stringify({
            untilMs: this.cooldownUntil,
            failureCount: this.rateLimitFailures,
            reason: this.cooldownReason,
          })
        );
      } else {
        window.sessionStorage.removeItem(COOLDOWN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage access errors
    }
  }

  public getCooldownState(): CooldownState {
    const remainingMs = Math.max(0, this.cooldownUntil - this.now());
    return {
      active: remainingMs > 0,
      untilMs: remainingMs > 0 ? this.cooldownUntil : 0,
      remainingSec: Math.ceil(remainingMs / 1000),
      failureCount: this.rateLimitFailures,
      reason: remainingMs > 0 ? this.cooldownReason : "",
    };
  }

  public isInCooldown(): boolean {
    return this.now() < this.cooldownUntil;
  }

  public subscribeCooldown(listener: CooldownListener): () => void {
    this.cooldownListeners.add(listener);
    listener(this.getCooldownState());
    return () => {
      this.cooldownListeners.delete(listener);
    };
  }

  private emitCooldown(): void {
    const state = this.getCooldownState();
    for (const listener of this.cooldownListeners) {
      try {
        listener(state);
      } catch {
        // Ignore subscriber error
      }
    }
  }

  public triggerRateLimitCooldown(
    retryAfterHeader?: string | null,
    reason = "Rate limit exceeded",
    bodyRetryAfterSec = 0
  ): CooldownState {
    const nowMs = this.now();
    this.rateLimitFailures = Math.min(this.rateLimitFailures + 1, 6);

    const parsedHeaderMs = parseRetryAfterMs(retryAfterHeader, nowMs);
    let cooldownMs: number;
    if (parsedHeaderMs !== null) {
      cooldownMs = parsedHeaderMs;
    } else if (bodyRetryAfterSec > 0) {
      cooldownMs = Math.min(bodyRetryAfterSec * 1000, BACKOFF_MAX_MS);
    } else {
      const exp = Math.min(this.rateLimitFailures - 1, 3); // 15s, 30s, 60s, 120s
      const baseMs = Math.min(BACKOFF_BASE_MS * Math.pow(2, exp), BACKOFF_MAX_MS);
      const jitterFactor = 0.85 + this.random() * 0.3; // +-15% jitter
      cooldownMs = Math.min(Math.round(baseMs * jitterFactor), BACKOFF_MAX_MS);
    }

    this.cooldownUntil = Math.max(this.cooldownUntil, nowMs + cooldownMs);
    this.cooldownReason = reason;
    this.saveCooldown();
    this.emitCooldown();
    return this.getCooldownState();
  }

  private resetCooldownOnSuccess(): void {
    if (this.rateLimitFailures > 0 || this.cooldownUntil > 0) {
      this.rateLimitFailures = 0;
      this.cooldownUntil = 0;
      this.cooldownReason = "";
      this.saveCooldown();
      this.emitCooldown();
    }
  }

  public clearCooldown(): void {
    this.resetCooldownOnSuccess();
  }

  private buildCacheKey(method: string, rawUrl: string, body?: BodyInit | null): string {
    const norm = normalizeUrl(rawUrl);
    if (method === "GET" || method === "HEAD") {
      return `${method}:${norm}`;
    }
    return `${method}:${norm}:${hashBody(body)}`;
  }

  private getLru<T>(key: string): CacheEntry<T> | undefined {
    const entry = this.cache.get(key);
    if (!entry) return undefined;
    // Refresh recency order for LRU eviction
    this.cache.delete(key);
    this.cache.set(key, entry);
    return entry as CacheEntry<T>;
  }

  public primeCache<T>(rawUrl: string, data: T, ttlMs?: number, etag?: string): void {
    const key = this.buildCacheKey("GET", rawUrl);
    const ttl = getEndpointTtl(rawUrl, ttlMs);
    const nowMs = this.now();
    this.cache.delete(key);
    this.cache.set(key, {
      data,
      cachedAt: nowMs,
      expiresAt: nowMs + ttl,
      etag,
    });
    while (this.cache.size > this.maxEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) this.cache.delete(oldestKey);
      else break;
    }
  }

  public getCachedValue<T>(rawUrl: string): { data: T; isStale: boolean } | null {
    const key = this.buildCacheKey("GET", rawUrl);
    const entry = this.getLru<T>(key);
    if (!entry) return null;
    return { data: entry.data, isStale: entry.expiresAt <= this.now() };
  }

  public invalidate(prefix?: string): void {
    if (!prefix) {
      this.cache.clear();
      return;
    }
    const normPrefix = normalizeUrl(prefix);
    for (const key of Array.from(this.cache.keys())) {
      const keyPath = key.slice(key.indexOf(":") + 1);
      if (keyPath.startsWith(normPrefix)) {
        this.cache.delete(key);
      }
    }
  }

  public getCacheSize(): number {
    return this.cache.size;
  }

  private getMutationInvalidationPrefixes(url: string, explicit?: string[]): string[] {
    if (explicit && explicit.length > 0) return explicit;
    const p = normalizeUrl(url);
    if (p.startsWith("/api/phishing")) return ["/api/phishing/history", "/api/phishing/crowdsourced", "/api/dashboard"];
    if (p.startsWith("/api/malware")) return ["/api/malware/history", "/api/dashboard"];
    if (p.startsWith("/api/email")) return ["/api/email/history", "/api/dashboard"];
    if (p.startsWith("/api/quick-scan")) return ["/api/phishing/history", "/api/malware/history", "/api/email/history", "/api/dashboard"];
    if (p.startsWith("/api/alerts")) return ["/api/alerts", "/api/dashboard"];
    if (p.startsWith("/api/settings") || p.startsWith("/api/webhooks")) return ["/api/settings"];
    if (p.startsWith("/api/network")) return ["/api/network", "/api/alerts", "/api/dashboard"];
    if (p.startsWith("/api/threat-intel")) return ["/api/threat-intel", "/api/threat-intelligence", "/api/dashboard"];
    if (p.startsWith("/api/history")) return ["/api/dashboard", "/api/phishing/history", "/api/malware/history", "/api/email/history"];
    if (p.startsWith("/api/ml") || p.startsWith("/api/admin/ml")) return ["/api/ml/performance", "/api/admin/ml"];
    if (p.startsWith("/api/admin")) {
      return [
        "/api/admin/overview",
        "/api/admin/system-health",
        "/api/admin/rbac",
        "/api/admin/users",
        "/api/admin/backups",
        "/api/admin/audit",
      ];
    }
    return ["/api/dashboard"];
  }

  public async requestWithMeta<T>(rawUrl: string, options: ApiRequestOptions = {}): Promise<ApiClientResult<T>> {
    const method = (options.method || "GET").toUpperCase();
    const isGet = method === "GET";
    const bypassCache = Boolean(options.bypassCache);
    const dedupe = options.dedupe !== undefined ? options.dedupe : isGet;
    const ttlMs = getEndpointTtl(rawUrl, options.ttlMs);
    const cacheKey = this.buildCacheKey(method, rawUrl, options.body);
    const nowMs = this.now();

    const {
      bypassCache: _b,
      ttlMs: _t,
      dedupe: _d,
      invalidatePrefixes,
      allowDuringCooldown,
      ...fetchOpts
    } = options;

    if (isGet && !bypassCache) {
      const cached = this.getLru<T>(cacheKey);
      if (cached && cached.expiresAt > nowMs) {
        return {
          data: cached.data,
          isStale: false,
          fromCache: true,
          cooldownRemainingSec: this.getCooldownState().remainingSec,
        };
      }
      if (this.isInCooldown() && cached) {
        return {
          data: cached.data,
          isStale: true,
          fromCache: true,
          cooldownRemainingSec: this.getCooldownState().remainingSec,
        };
      }
    }

    if (dedupe) {
      const pending = this.inFlight.get(cacheKey);
      if (pending) {
        return pending as Promise<ApiClientResult<T>>;
      }
    }

    // If cooldown is active, suppress non-forced reads and return stale cache if available
    if (this.isInCooldown() && !allowDuringCooldown && (isGet || bypassCache)) {
      const cached = isGet ? this.getLru<T>(cacheKey) : undefined;
      if (cached) {
        return {
          data: cached.data,
          isStale: true,
          fromCache: true,
          cooldownRemainingSec: this.getCooldownState().remainingSec,
        };
      }
      const cooldown = this.getCooldownState();
      throw new ApiError(`Proxy cooling down — retrying in ${cooldown.remainingSec}s`, {
        status: 429,
        isRateLimited: true,
        retryAfterSec: cooldown.remainingSec,
      });
    }

    const execPromise = (async (): Promise<ApiClientResult<T>> => {
      const headers = new Headers(fetchOpts.headers || undefined);
      if (!headers.has("Content-Type") && fetchOpts.body && typeof fetchOpts.body === "string") {
        headers.set("Content-Type", "application/json");
      }

      const cachedEntry = isGet ? this.getLru<T>(cacheKey) : undefined;
      if (isGet && !bypassCache && cachedEntry?.etag && !headers.has("If-None-Match")) {
        headers.set("If-None-Match", cachedEntry.etag);
      }

      let res: Response;
      try {
        res = await this.fetchImpl(rawUrl, {
          ...fetchOpts,
          method,
          headers,
        });
      } catch (err: any) {
        if (err?.name === "AbortError" || options.signal?.aborted) {
          throw new ApiError("Request cancelled", { isAborted: true });
        }
        throw new ApiError(err?.message || "Network error");
      }

      if (res.status === 304 && cachedEntry) {
        this.resetCooldownOnSuccess();
        this.primeCache(rawUrl, cachedEntry.data, ttlMs, cachedEntry.etag);
        return {
          data: cachedEntry.data,
          isStale: false,
          fromCache: true,
          cooldownRemainingSec: 0,
        };
      }

      const contentType = String(res.headers.get("content-type") || "").toLowerCase();
      let rawText = "";
      try {
        rawText = await res.text();
      } catch (err: any) {
        if (err?.name === "AbortError" || options.signal?.aborted) {
          throw new ApiError("Request cancelled", { isAborted: true });
        }
        throw new ApiError("Failed to read response body", { status: res.status });
      }

      const { message, retryAfterSecFromBody, parsedJson } = safeExtractMessage(
        res.status,
        rawText,
        contentType
      );

      if (!res.ok) {
        if (isRateLimitError(res.status, rawText || message)) {
          const retryHeader = res.headers.get("retry-after");
          const cd = this.triggerRateLimitCooldown(retryHeader, message, retryAfterSecFromBody);
          if (isGet && cachedEntry) {
            return {
              data: cachedEntry.data,
              isStale: true,
              fromCache: true,
              cooldownRemainingSec: cd.remainingSec,
            };
          }
          throw new ApiError(`Proxy cooling down — retrying in ${cd.remainingSec}s`, {
            status: 429,
            isRateLimited: true,
            retryAfterSec: cd.remainingSec,
          });
        }

        throw new ApiError(message, {
          status: res.status,
          isRateLimited: false,
        });
      }

      // Guard against reverse proxies returning HTTP 200 plain-text rate limit pages
      if (isRateLimitError(res.status, rawText)) {
        const cd = this.triggerRateLimitCooldown(res.headers.get("retry-after"), message);
        if (isGet && cachedEntry) {
          return {
            data: cachedEntry.data,
            isStale: true,
            fromCache: true,
            cooldownRemainingSec: cd.remainingSec,
          };
        }
        throw new ApiError(`Proxy cooling down — retrying in ${cd.remainingSec}s`, {
          status: 429,
          isRateLimited: true,
          retryAfterSec: cd.remainingSec,
        });
      }

      if (parsedJson === null) {
        throw new ApiError("Unexpected non-JSON response from server", { status: res.status });
      }

      this.resetCooldownOnSuccess();

      const unwrapped = (
        parsedJson && typeof parsedJson === "object" && "data" in parsedJson
          ? parsedJson.data
          : parsedJson
      ) as T;

      if (isGet) {
        const etag = res.headers.get("etag") || undefined;
        this.primeCache(rawUrl, unwrapped, ttlMs, etag);
      } else {
        const prefixes = this.getMutationInvalidationPrefixes(rawUrl, invalidatePrefixes);
        prefixes.forEach((p) => this.invalidate(p));
      }

      return {
        data: unwrapped,
        isStale: false,
        fromCache: false,
        cooldownRemainingSec: 0,
      };
    })();

    if (dedupe) {
      this.inFlight.set(cacheKey, execPromise as Promise<ApiClientResult<unknown>>);
    }

    try {
      return await execPromise;
    } finally {
      if (dedupe && this.inFlight.get(cacheKey) === execPromise) {
        this.inFlight.delete(cacheKey);
      }
    }
  }

  public async request<T>(rawUrl: string, options: ApiRequestOptions = {}): Promise<T> {
    const result = await this.requestWithMeta<T>(rawUrl, options);
    return result.data;
  }
}

export const apiClient = new CentralizedApiClient();
