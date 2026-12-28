import { apiClient, isRateLimitError } from "./apiClient";

export type SpeedTestPhase =
  | "idle"
  | "ping"
  | "download"
  | "upload"
  | "completed"
  | "error"
  | "cancelled";

export interface SpeedTestSample {
  /** Milliseconds elapsed since start of current phase */
  t: number;
  phase: "download" | "upload";
  mbps: number;
}

export interface SpeedTestProgress {
  phase: SpeedTestPhase;
  progress: number;
  liveMbps: number;
  pingMs: number | null;
  minPingMs: number | null;
  jitterMs: number | null;
  downloadMbps: number | null;
  uploadMbps: number | null;
  peakDownloadMbps: number;
  peakUploadMbps: number;
  downloadedBytes: number;
  uploadedBytes: number;
  pingSamples: number[];
  samples: SpeedTestSample[];
  statusText: string;
}

export type SpeedTestProvider = "local" | "cloudflare";

export interface SpeedTestResult {
  provider: SpeedTestProvider;
  pingMs: number;
  minPingMs: number;
  jitterMs: number;
  downloadMbps: number;
  uploadMbps: number;
  peakDownloadMbps: number;
  peakUploadMbps: number;
  downloadedBytes: number;
  uploadedBytes: number;
  pingSamples: number[];
  samples: SpeedTestSample[];
  testDurationMs: number;
  completedAt: string;
  totalRequests: number;
}

export interface RunSpeedTestOptions {
  signal: AbortSignal;
  provider?: SpeedTestProvider;
  onProgress: (state: SpeedTestProgress) => void;
  onRateLimit?: (cooldownSec: number) => void;
  fetchImpl?: typeof fetch;
  /** Optional custom upload executor for deterministic testing */
  uploadChunkImpl?: (url: string, payload: Uint8Array<ArrayBuffer>, signal: AbortSignal, onProgress: (loaded: number) => void) => Promise<void>;
}

export const SPEEDTEST_CONCURRENCY = 2;
export const SPEEDTEST_PING_COUNT = 2;
export const SPEEDTEST_DL_REQUESTS_PER_WORKER = 2;
export const SPEEDTEST_UL_REQUESTS_PER_WORKER = 3;
export const SPEEDTEST_MAX_TOTAL_REQUESTS = 12; // 2 ping + 4 download + 6 upload = 12 max
export const SPEEDTEST_RATE_LIMIT_COOLDOWN_SEC = 30;

const DOWNLOAD_STREAM_BYTES = 10 * 1024 * 1024; // 10 MB per stream request
const DOWNLOAD_DURATION_MS = 4500;
const UPLOAD_DURATION_MS = 4500;
const LOCAL_UPLOAD_CHUNK_BYTES = 512 * 1024; // 512 KB chunk (safe under 1 MB reverse-proxy limits)
const LOCAL_UPLOAD_FAST_CHUNK_BYTES = 768 * 1024; // 768 KB chunk on faster local links
const CLOUDFLARE_UPLOAD_CHUNK_BYTES = 2 * 1024 * 1024; // 2 MB incompressible chunk
const CLOUDFLARE_UPLOAD_FAST_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MB chunk on faster links
const FALLBACK_UPLOAD_CHUNK_BYTES = 256 * 1024; // 256 KB fallback if proxy returns 413
const WARMUP_MS = 400;
const SAMPLE_INTERVAL_MS = 140;
const SLIDING_WINDOW_MS = 1200;

export class SpeedTestRateLimitError extends Error {
  retryAfterSec: number;
  constructor(retryAfterSec = SPEEDTEST_RATE_LIMIT_COOLDOWN_SEC) {
    super(`Speed test stopped — rate limit hit. Wait ~${retryAfterSec}s before retrying.`);
    this.name = "SpeedTestRateLimitError";
    this.retryAfterSec = retryAfterSec;
  }
}

function bytesPerSecToMbps(bytes: number, elapsedMs: number): number {
  if (elapsedMs <= 0 || bytes <= 0) return 0;
  return Number(((bytes * 8) / (elapsedMs / 1000) / 1_000_000).toFixed(2));
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[mid - 1] + sorted[mid]) / 2
    : sorted[mid];
}

function calculateJitter(values: number[]): number {
  if (values.length < 2) return 0;
  let sumDiff = 0;
  for (let i = 1; i < values.length; i++) {
    sumDiff += Math.abs(values[i] - values[i - 1]);
  }
  return sumDiff / (values.length - 1);
}

function createAbortError(): Error {
  const err = new Error("Speed test cancelled");
  err.name = "AbortError";
  return err;
}

function createRandomPayload(sizeBytes: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(sizeBytes);
  const data = new Uint8Array(buffer);
  const maxChunk = 65536;
  const cryptoObj = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.getRandomValues === "function") {
    for (let offset = 0; offset < sizeBytes; offset += maxChunk) {
      const end = Math.min(offset + maxChunk, sizeBytes);
      cryptoObj.getRandomValues(data.subarray(offset, end));
    }
  }
  return data;
}

function computeSlidingMbps(
  history: Array<{ t: number; bytes: number }>,
  nowMs: number
): number {
  const cutoff = nowMs - SLIDING_WINDOW_MS;
  let oldest = history[0];
  for (let i = history.length - 1; i >= 0; i--) {
    if (history[i].t <= cutoff) {
      oldest = history[i];
      break;
    }
    oldest = history[i];
  }
  const latest = history[history.length - 1];
  if (!oldest || !latest || latest.t <= oldest.t) return 0;
  return bytesPerSecToMbps(latest.bytes - oldest.bytes, latest.t - oldest.t);
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(createAbortError());
      return;
    }
    const timer = globalThis.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      globalThis.clearTimeout(timer);
      reject(createAbortError());
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export async function runRealSpeedTest({
  signal,
  provider = "local",
  onProgress,
  onRateLimit,
  fetchImpl = (input, init) => fetch(input, init),
  uploadChunkImpl,
}: RunSpeedTestOptions): Promise<SpeedTestResult> {
  if (apiClient.isInCooldown()) {
    const sec = Math.max(SPEEDTEST_RATE_LIMIT_COOLDOWN_SEC, apiClient.getCooldownState().remainingSec);
    onRateLimit?.(sec);
    throw new SpeedTestRateLimitError(sec);
  }

  const isCloudflare = provider === "cloudflare";
  const pingUrl = (nonce: string) =>
    isCloudflare
      ? `https://speed.cloudflare.com/__down?bytes=0&t=${nonce}`
      : `/api/network/speedtest/ping?t=${nonce}`;
  const downloadUrl = (workerId: number, nonce: string) =>
    isCloudflare
      ? `https://speed.cloudflare.com/__down?bytes=${DOWNLOAD_STREAM_BYTES}&s=${workerId}&t=${nonce}`
      : `/api/network/speedtest/down?bytes=${DOWNLOAD_STREAM_BYTES}&s=${workerId}&t=${nonce}`;
  const uploadUrl = (workerId: number, nonce: string) =>
    isCloudflare
      ? `https://speed.cloudflare.com/__up?s=${workerId}&t=${nonce}`
      : `/api/network/speedtest/up?s=${workerId}&t=${nonce}`;

  // One shared AbortController across all phases & workers
  const runAbort = new AbortController();
  const onParentAbort = () => runAbort.abort();
  if (signal.aborted) throw createAbortError();
  signal.addEventListener("abort", onParentAbort, { once: true });

  let rateLimitError: SpeedTestRateLimitError | null = null;
  let totalRequests = 0;

  const triggerGlobalRateLimit = (retryAfterHeader?: string | null, reason = "Rate exceeded.") => {
    if (rateLimitError) return;
    const cd = apiClient.triggerRateLimitCooldown(retryAfterHeader, reason);
    const sec = Math.max(SPEEDTEST_RATE_LIMIT_COOLDOWN_SEC, cd.remainingSec);
    rateLimitError = new SpeedTestRateLimitError(sec);
    onRateLimit?.(sec);
    runAbort.abort();
  };

  const reserveRequest = (): boolean => {
    if (runAbort.signal.aborted || totalRequests >= SPEEDTEST_MAX_TOTAL_REQUESTS) {
      return false;
    }
    totalRequests += 1;
    return true;
  };

  const overallStart = performance.now();
  const samples: SpeedTestSample[] = [];
  const pingSamples: number[] = [];

  let pingMs: number | null = null;
  let minPingMs: number | null = null;
  let jitterMs: number | null = null;
  let downloadMbps: number | null = null;
  let uploadMbps: number | null = null;
  let peakDownloadMbps = 0;
  let peakUploadMbps = 0;
  let downloadedBytes = 0;
  let uploadedBytes = 0;

  const emit = (
    phase: SpeedTestPhase,
    progress: number,
    liveMbps: number,
    statusText: string
  ) => {
    onProgress({
      phase,
      progress: Math.min(100, Math.max(0, progress)),
      liveMbps: Number(Math.max(0, liveMbps).toFixed(2)),
      pingMs,
      minPingMs,
      jitterMs,
      downloadMbps,
      uploadMbps,
      peakDownloadMbps: Number(peakDownloadMbps.toFixed(2)),
      peakUploadMbps: Number(peakUploadMbps.toFixed(2)),
      downloadedBytes,
      uploadedBytes,
      pingSamples: [...pingSamples],
      samples: [...samples],
      statusText,
    });
  };

  const checkAbortOrRateLimit = () => {
    if (rateLimitError) throw rateLimitError;
    if (signal.aborted || runAbort.signal.aborted) throw createAbortError();
  };

  try {
    // --- Phase 1: Bounded Ping & Jitter (max 2 requests) ---
    emit("ping", 4, 0, "Measuring latency & jitter...");
    for (let i = 0; i < SPEEDTEST_PING_COUNT; i++) {
      checkAbortOrRateLimit();
      if (!reserveRequest()) break;
      const nonce = `${Date.now()}-${i}-${Math.random().toString(36).slice(2, 8)}`;
      const t0 = performance.now();
      const res = await fetchImpl(pingUrl(nonce), {
        method: "GET",
        cache: "no-store",
        signal: runAbort.signal,
      });
      const bodyText = await res.text().catch(() => "");
      if (isRateLimitError(res.status, bodyText)) {
        triggerGlobalRateLimit(res.headers.get("retry-after"), bodyText);
        throw rateLimitError!;
      }
      if (!res.ok) {
        throw new Error(
          isCloudflare
            ? `Cloudflare endpoint returned HTTP ${res.status} (switch to Local Server if blocked by CORS)`
            : `Ping endpoint returned HTTP ${res.status}`
        );
      }
      const rtt = performance.now() - t0;
      pingSamples.push(Number(rtt.toFixed(1)));
      pingMs = Number(median(pingSamples).toFixed(1));
      minPingMs = Number(Math.min(...pingSamples).toFixed(1));
      jitterMs = Number(calculateJitter(pingSamples).toFixed(1));

      emit("ping", ((i + 1) / SPEEDTEST_PING_COUNT) * 14, 0, `Sampling latency (${i + 1}/${SPEEDTEST_PING_COUNT})...`);
    }

    if (pingSamples.length === 0 || pingMs === null || minPingMs === null || jitterMs === null) {
      throw new Error("Unable to collect valid latency samples.");
    }

    // --- Phase 2: Bounded Parallel Download (max 2 workers * 2 requests = 4) ---
    checkAbortOrRateLimit();
    emit("download", 15, 0, `Starting ${SPEEDTEST_CONCURRENCY} parallel download streams...`);

    const dlStart = performance.now();
    let dlWarmupTime: number | null = null;
    let dlWarmupBytes = 0;
    let dlTotalBytes = 0;
    let dlSmoothedMbps = 0;
    let dlErrors = 0;
    const dlHistory: Array<{ t: number; bytes: number }> = [{ t: 0, bytes: 0 }];

    const dlAbort = new AbortController();
    const linkDlAbort = () => dlAbort.abort();
    runAbort.signal.addEventListener("abort", linkDlAbort, { once: true });

    const dlSampler = globalThis.setInterval(() => {
      const elapsed = performance.now() - dlStart;
      if (dlWarmupTime === null && elapsed >= WARMUP_MS) {
        dlWarmupTime = elapsed;
        dlWarmupBytes = dlTotalBytes;
      }
      dlHistory.push({ t: elapsed, bytes: dlTotalBytes });
      if (dlHistory.length > 40) dlHistory.shift();

      const instant = computeSlidingMbps(dlHistory, elapsed);
      dlSmoothedMbps = dlSmoothedMbps === 0 ? instant : dlSmoothedMbps * 0.6 + instant * 0.4;
      if (elapsed >= WARMUP_MS && instant > peakDownloadMbps) {
        peakDownloadMbps = instant;
      }

      downloadedBytes = dlTotalBytes;
      samples.push({ t: elapsed, phase: "download", mbps: Number(dlSmoothedMbps.toFixed(2)) });

      const phaseRatio = Math.min(1, elapsed / DOWNLOAD_DURATION_MS);
      emit(
        "download",
        15 + phaseRatio * 42,
        dlSmoothedMbps,
        elapsed < WARMUP_MS ? "Stabilizing download streams..." : `Testing download (${SPEEDTEST_CONCURRENCY} streams)...`
      );
    }, SAMPLE_INTERVAL_MS);

    const runDownloadWorker = async (workerId: number) => {
      for (let iteration = 0; iteration < SPEEDTEST_DL_REQUESTS_PER_WORKER; iteration++) {
        if (dlAbort.signal.aborted || runAbort.signal.aborted || performance.now() - dlStart >= DOWNLOAD_DURATION_MS) {
          break;
        }
        if (!reserveRequest()) break;
        const nonce = `${Date.now()}-${workerId}-${iteration}-${Math.random().toString(36).slice(2, 7)}`;
        try {
          const res = await fetchImpl(downloadUrl(workerId, nonce), {
            method: "GET",
            cache: "no-store",
            signal: dlAbort.signal,
          });
          if (res.status === 429) {
            const txt = await res.text().catch(() => "");
            triggerGlobalRateLimit(res.headers.get("retry-after"), txt || "Rate exceeded.");
            return;
          }
          if (!res.ok) {
            const txt = await res.text().catch(() => "");
            if (isRateLimitError(res.status, txt)) {
              triggerGlobalRateLimit(res.headers.get("retry-after"), txt);
              return;
            }
            dlErrors += 1;
            if (dlErrors >= 2) {
              runAbort.abort();
            }
            return;
          }

          if (res.body && typeof res.body.getReader === "function") {
            const reader = res.body.getReader();
            while (!dlAbort.signal.aborted && !runAbort.signal.aborted && performance.now() - dlStart < DOWNLOAD_DURATION_MS) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value) dlTotalBytes += value.byteLength;
            }
            try {
              await reader.cancel();
            } catch {
              // Ignore cancel error
            }
          } else {
            const buf = await res.arrayBuffer();
            dlTotalBytes += buf.byteLength;
          }
        } catch (err: any) {
          if (dlAbort.signal.aborted || runAbort.signal.aborted || err?.name === "AbortError") break;
          if (isRateLimitError(0, String(err?.message || ""))) {
            triggerGlobalRateLimit(null, String(err?.message || ""));
            return;
          }
          dlErrors += 1;
          if (dlErrors >= 2) {
            runAbort.abort();
            return;
          }
        }
      }
    };

    const dlTimer = globalThis.setTimeout(() => dlAbort.abort(), DOWNLOAD_DURATION_MS);
    try {
      await Promise.allSettled(
        Array.from({ length: SPEEDTEST_CONCURRENCY }, (_, i) => runDownloadWorker(i))
      );
    } finally {
      globalThis.clearTimeout(dlTimer);
      globalThis.clearInterval(dlSampler);
      runAbort.signal.removeEventListener("abort", linkDlAbort);
    }

    checkAbortOrRateLimit();

    if (dlTotalBytes === 0) {
      throw new Error("Download test failed — server did not return binary payload.");
    }

    const dlEnd = performance.now() - dlStart;
    downloadedBytes = dlTotalBytes;
    if (dlWarmupTime !== null && dlEnd - dlWarmupTime >= 400 && dlTotalBytes > dlWarmupBytes) {
      downloadMbps = bytesPerSecToMbps(dlTotalBytes - dlWarmupBytes, dlEnd - dlWarmupTime);
    } else {
      downloadMbps = bytesPerSecToMbps(dlTotalBytes, Math.max(1, dlEnd));
    }
    if (downloadMbps > peakDownloadMbps) peakDownloadMbps = downloadMbps;

    emit("download", 57, downloadMbps, `Download measured: ${downloadMbps.toFixed(1)} Mbps`);
    await sleepAbortable(200, runAbort.signal);

    // --- Phase 3: Bounded Parallel Upload (max 2 workers * 3 requests = 6) ---
    checkAbortOrRateLimit();
    emit("upload", 58, 0, `Starting ${SPEEDTEST_CONCURRENCY} parallel upload streams...`);

    const smallPayload = createRandomPayload(
      isCloudflare ? CLOUDFLARE_UPLOAD_CHUNK_BYTES : LOCAL_UPLOAD_CHUNK_BYTES
    );
    const largePayload = createRandomPayload(
      isCloudflare ? CLOUDFLARE_UPLOAD_FAST_CHUNK_BYTES : LOCAL_UPLOAD_FAST_CHUNK_BYTES
    );
    const fallbackPayload = createRandomPayload(FALLBACK_UPLOAD_CHUNK_BYTES);

    const ulStart = performance.now();
    let ulStop = false;
    let ulWarmupTime: number | null = null;
    let ulWarmupBytes = 0;
    let ulTotalBytes = 0;
    let ulSmoothedMbps = 0;
    let ulErrors = 0;
    let useFallbackChunkSize = false;
    let lastUploadError: string | null = null;
    const activeXhrs = new Set<XMLHttpRequest>();
    const ulAbort = new AbortController();
    const ulHistory: Array<{ t: number; bytes: number }> = [{ t: 0, bytes: 0 }];

    const abortAllUploads = () => {
      ulStop = true;
      ulAbort.abort();
      for (const xhr of activeXhrs) {
        try {
          xhr.abort();
        } catch {
          // Ignore
        }
      }
      activeXhrs.clear();
    };

    runAbort.signal.addEventListener("abort", abortAllUploads, { once: true });

    const ulSampler = globalThis.setInterval(() => {
      const elapsed = performance.now() - ulStart;
      if (ulWarmupTime === null && elapsed >= WARMUP_MS) {
        ulWarmupTime = elapsed;
        ulWarmupBytes = ulTotalBytes;
      }
      ulHistory.push({ t: elapsed, bytes: ulTotalBytes });
      if (ulHistory.length > 40) ulHistory.shift();

      const instant = computeSlidingMbps(ulHistory, elapsed);
      ulSmoothedMbps = ulSmoothedMbps === 0 ? instant : ulSmoothedMbps * 0.6 + instant * 0.4;
      if (elapsed >= WARMUP_MS && instant > peakUploadMbps) {
        peakUploadMbps = instant;
      }

      uploadedBytes = ulTotalBytes;
      samples.push({ t: elapsed, phase: "upload", mbps: Number(ulSmoothedMbps.toFixed(2)) });

      const phaseRatio = Math.min(1, elapsed / UPLOAD_DURATION_MS);
      emit(
        "upload",
        58 + phaseRatio * 40,
        ulSmoothedMbps,
        elapsed < WARMUP_MS ? "Stabilizing upload streams..." : `Testing upload (${SPEEDTEST_CONCURRENCY} streams)...`
      );
    }, SAMPLE_INTERVAL_MS);

    const sendOneUploadChunk = (workerId: number, iteration: number): Promise<void> => {
      const payload = useFallbackChunkSize
        ? fallbackPayload
        : ulSmoothedMbps >= 12
        ? largePayload
        : smallPayload;
      const nonce = `${Date.now()}-${workerId}-${iteration}-${Math.random().toString(36).slice(2, 7)}`;
      const url = uploadUrl(workerId, nonce);

      if (uploadChunkImpl) {
        let lastLoaded = 0;
        return uploadChunkImpl(url, payload, ulAbort.signal, (loaded) => {
          if (ulStop) return;
          const delta = loaded - lastLoaded;
          if (delta > 0) {
            lastLoaded = loaded;
            ulTotalBytes += delta;
          }
        })
          .then(() => {
            if (lastLoaded < payload.byteLength && !ulStop) {
              ulTotalBytes += payload.byteLength - lastLoaded;
            }
          })
          .catch((err) => {
            if (lastLoaded > 0) {
              ulTotalBytes = Math.max(0, ulTotalBytes - lastLoaded);
              lastLoaded = 0;
            }
            throw err;
          });
      }

      return new Promise((resolve, reject) => {
        if (ulStop || ulAbort.signal.aborted) {
          resolve();
          return;
        }
        const xhr = new XMLHttpRequest();
        activeXhrs.add(xhr);

        let lastLoaded = 0;
        const revertUploaded = () => {
          if (lastLoaded > 0) {
            ulTotalBytes = Math.max(0, ulTotalBytes - lastLoaded);
            lastLoaded = 0;
          }
        };

        xhr.open("POST", url, true);
        xhr.timeout = 10_000;
        // Do NOT set Cache-Control on upload XHR: Cloudflare's CORS policy only allows
        // authorization and content-type, so Cache-Control triggers a failing preflight.
        xhr.setRequestHeader("Content-Type", "application/octet-stream");

        xhr.upload.onprogress = (event) => {
          if (ulStop || !event.lengthComputable) return;
          const delta = event.loaded - lastLoaded;
          if (delta > 0) {
            lastLoaded = event.loaded;
            ulTotalBytes += delta;
          }
        };

        const cleanup = () => activeXhrs.delete(xhr);

        xhr.onload = () => {
          cleanup();
          if (xhr.status >= 200 && xhr.status < 300) {
            if (lastLoaded < payload.byteLength && !ulStop) {
              ulTotalBytes += payload.byteLength - lastLoaded;
            }
            resolve();
          } else {
            revertUploaded();
            const respText = typeof xhr.responseText === "string" ? xhr.responseText : "";
            if (isRateLimitError(xhr.status, respText)) {
              triggerGlobalRateLimit(xhr.getResponseHeader("retry-after"), respText || `HTTP ${xhr.status}`);
              resolve();
              return;
            }
            if (xhr.status === 413) {
              useFallbackChunkSize = true;
            }
            const err = new Error(
              xhr.status === 413
                ? "Upload payload too large (HTTP 413)"
                : `Upload endpoint returned HTTP ${xhr.status}`
            ) as Error & { status?: number };
            err.status = xhr.status;
            reject(err);
          }
        };

        xhr.onerror = () => {
          cleanup();
          revertUploaded();
          reject(
            new Error(
              isCloudflare
                ? "Upload blocked or failed (CORS/network error reaching Cloudflare)"
                : "Upload network error reaching server"
            )
          );
        };

        xhr.ontimeout = () => {
          cleanup();
          revertUploaded();
          reject(new Error("Upload request timed out"));
        };

        xhr.onabort = () => {
          cleanup();
          resolve();
        };

        xhr.send(payload);
      });
    };

    const runUploadWorker = async (workerId: number) => {
      for (let iteration = 0; iteration < SPEEDTEST_UL_REQUESTS_PER_WORKER; iteration++) {
        if (ulStop || runAbort.signal.aborted || performance.now() - ulStart >= UPLOAD_DURATION_MS) {
          break;
        }
        if (!reserveRequest()) break;
        try {
          await sendOneUploadChunk(workerId, iteration);
        } catch (err: any) {
          if (ulStop || runAbort.signal.aborted || err?.name === "AbortError") break;
          if (isRateLimitError(err?.status ?? 0, String(err?.message || ""))) {
            triggerGlobalRateLimit(null, String(err?.message || ""));
            return;
          }
          lastUploadError = String(err?.message || "Server rejected upload payload.");
          ulErrors += 1;
          if (ulErrors >= 2) {
            abortAllUploads();
            return;
          }
        }
      }
    };

    const ulTimer = globalThis.setTimeout(abortAllUploads, UPLOAD_DURATION_MS);
    try {
      await Promise.allSettled(
        Array.from({ length: SPEEDTEST_CONCURRENCY }, (_, i) => runUploadWorker(i))
      );
    } finally {
      globalThis.clearTimeout(ulTimer);
      globalThis.clearInterval(ulSampler);
      abortAllUploads();
      runAbort.signal.removeEventListener("abort", abortAllUploads);
    }

    checkAbortOrRateLimit();

    if (ulTotalBytes === 0) {
      throw new Error(
        lastUploadError
          ? `Upload test failed — ${lastUploadError}`
          : "Upload test failed — server did not accept payload."
      );
    }

    const ulEnd = performance.now() - ulStart;
    uploadedBytes = ulTotalBytes;
    if (ulWarmupTime !== null && ulEnd - ulWarmupTime >= 400 && ulTotalBytes > ulWarmupBytes) {
      uploadMbps = bytesPerSecToMbps(ulTotalBytes - ulWarmupBytes, ulEnd - ulWarmupTime);
    } else {
      uploadMbps = bytesPerSecToMbps(ulTotalBytes, Math.max(1, ulEnd));
    }
    if (uploadMbps > peakUploadMbps) peakUploadMbps = uploadMbps;

    emit("completed", 100, 0, "Speed test complete");

    return {
      provider,
      pingMs,
      minPingMs,
      jitterMs,
      downloadMbps,
      uploadMbps,
      peakDownloadMbps: Number(peakDownloadMbps.toFixed(2)),
      peakUploadMbps: Number(peakUploadMbps.toFixed(2)),
      downloadedBytes,
      uploadedBytes,
      pingSamples,
      samples,
      testDurationMs: Math.round(performance.now() - overallStart),
      completedAt: new Date().toISOString(),
      totalRequests,
    };
  } catch (err: any) {
    if (rateLimitError) throw rateLimitError;
    throw err;
  } finally {
    signal.removeEventListener("abort", onParentAbort);
  }
}
