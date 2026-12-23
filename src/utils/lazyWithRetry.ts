import React, { lazy } from "react";

const CHUNK_RELOAD_KEY = "cybershield_chunk_reload_at";
const CHUNK_RELOAD_COOLDOWN_MS = 15_000;

export function isChunkLoadError(error: unknown): boolean {
  const message =
    error instanceof Error
      ? error.message
      : typeof error === "string"
      ? error
      : String((error as any)?.message || error || "");
  const name = error instanceof Error ? error.name : String((error as any)?.name || "");
  return (
    name === "ChunkLoadError" ||
    /Failed to fetch dynamically imported module/i.test(message) ||
    /Importing a module script failed/i.test(message) ||
    /error loading dynamically imported module/i.test(message) ||
    /Loading chunk [\w-]+ failed/i.test(message) ||
    /Unable to preload CSS/i.test(message) ||
    /Cannot read properties of undefined \(reading 'default'\)/i.test(message)
  );
}

export function tryReloadOnceOnChunkError(): boolean {
  try {
    const lastReloadRaw = sessionStorage.getItem(CHUNK_RELOAD_KEY);
    const lastReload = lastReloadRaw ? Number(lastReloadRaw) : 0;
    const now = Date.now();
    if (!Number.isFinite(lastReload) || now - lastReload > CHUNK_RELOAD_COOLDOWN_MS) {
      sessionStorage.setItem(CHUNK_RELOAD_KEY, String(now));
      window.location.reload();
      return true;
    }
  } catch {
    // sessionStorage unavailable; skip auto-reload to avoid loops
  }
  return false;
}

export function clearChunkReloadGuard(): void {
  try {
    sessionStorage.removeItem(CHUNK_RELOAD_KEY);
  } catch {
    // Ignore
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

export function lazyWithRetry<T extends React.ComponentType<any>>(
  importer: () => Promise<{ default: T }>,
  retries = 2
): React.LazyExoticComponent<T> {
  return lazy(async () => {
    const delays = [350, 900];
    let lastError: unknown;

    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        const mod = await importer();
        if (!mod || typeof mod !== "object" || !("default" in mod) || !mod.default) {
          const invalidErr = new Error("ChunkLoadError: Dynamic module resolved without a default export.");
          invalidErr.name = "ChunkLoadError";
          throw invalidErr;
        }
        clearChunkReloadGuard();
        return mod;
      } catch (err) {
        lastError = err;
        if (!isChunkLoadError(err) || attempt === retries) {
          break;
        }
        await delay(delays[attempt] ?? 900);
      }
    }

    if (isChunkLoadError(lastError) && tryReloadOnceOnChunkError()) {
      // Keep Suspense fallback active while the browser reloads fresh HTML & chunk manifests
      return new Promise<{ default: T }>(() => {});
    }

    throw lastError;
  });
}
