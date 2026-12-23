// Cross-browser MV3 extension API wrapper (Microsoft Edge / Chromium & Mozilla Firefox)
type ExtensionApi = typeof globalThis & {
  browser?: any;
  chrome?: any;
};

const g = globalThis as ExtensionApi;

export const ext: any = g.browser ?? g.chrome;

export const isFirefox: boolean =
  typeof g.browser !== "undefined" &&
  typeof g.browser?.runtime?.getBrowserInfo === "function";

export function getExtensionUrl(path: string): string {
  return ext.runtime.getURL(path.replace(/^\/+/, ""));
}

const usePromises = typeof g.browser !== "undefined";

function callApi<T = any>(
  fn: (...args: any[]) => any,
  ctx: any,
  args: any[],
  fallback?: T
): Promise<T> {
  if (usePromises) {
    return Promise.resolve(fn.apply(ctx, args)).then(
      (res: T) => (res ?? fallback) as T
    );
  }
  return new Promise((resolve, reject) => {
    try {
      fn.apply(ctx, [
        ...args,
        (res: T) => {
          const err = ext.runtime?.lastError;
          if (err) reject(new Error(err.message));
          else resolve((res ?? fallback) as T);
        },
      ]);
    } catch (e) {
      reject(e);
    }
  });
}

export async function storageLocalGet<T = Record<string, any>>(
  keys: string | string[] | null
): Promise<T> {
  return callApi<T>(ext.storage.local.get, ext.storage.local, [keys], {} as T);
}

export async function storageLocalSet(items: Record<string, any>): Promise<void> {
  await callApi<void>(ext.storage.local.set, ext.storage.local, [items]);
}

function getSessionArea() {
  // MV3 storage.session is preferred for ephemeral per-tab state; falls back cleanly to storage.local
  return ext.storage?.session ?? ext.storage.local;
}

export async function storageSessionGet<T = Record<string, any>>(
  keys: string | string[] | null
): Promise<T> {
  const area = getSessionArea();
  return callApi<T>(area.get, area, [keys], {} as T);
}

export async function storageSessionSet(items: Record<string, any>): Promise<void> {
  const area = getSessionArea();
  await callApi<void>(area.set, area, [items]);
}

export async function storageSessionRemove(keys: string | string[]): Promise<void> {
  const area = getSessionArea();
  await callApi<void>(area.remove, area, [keys]);
}

export async function sendMessage<T = any>(message: Record<string, any>): Promise<T> {
  return callApi<T>(ext.runtime.sendMessage, ext.runtime, [message]);
}

export async function updateTabUrl(tabId: number, url: string): Promise<void> {
  try {
    await callApi<void>(ext.tabs.update, ext.tabs, [tabId, { url }]);
  } catch {
    // Tab may have closed during scan
  }
}

export async function getActiveTab(): Promise<{ id?: number; url?: string; title?: string } | null> {
  try {
    const tabs = await callApi<any[]>(ext.tabs.query, ext.tabs, [{ active: true, currentWindow: true }], []);
    return tabs?.[0] ?? null;
  } catch {
    return null;
  }
}
