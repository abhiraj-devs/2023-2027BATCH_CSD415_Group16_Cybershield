import { useEffect, useRef } from "react";
import { apiClient } from "../services/apiClient";

export const FALLBACK_POLL_INTERVAL_MS = 30_000;
export const SSE_RECOVERY_BACKOFF_MS = 90_000;
const LEADER_CHANNEL_NAME = "cybershield_sync_bus_v1";
const LEADER_LEASE_MS = 12_000;

interface SyncBusMessage {
  type: "snapshot" | "leader_heartbeat" | "leader_resign";
  channel: string;
  tabId: string;
  payload?: unknown;
  ts: number;
}

const TAB_ID = `tab_${Math.random().toString(36).slice(2, 10)}_${Date.now()}`;

let sharedBus: BroadcastChannel | null | undefined;
function getSyncBus(): BroadcastChannel | null {
  if (sharedBus !== undefined) return sharedBus;
  if (typeof window === "undefined" || typeof BroadcastChannel === "undefined") {
    sharedBus = null;
    return null;
  }
  try {
    const ch = new BroadcastChannel(LEADER_CHANNEL_NAME);
    (ch as any).unref?.();
    sharedBus = ch;
  } catch {
    sharedBus = null;
  }
  return sharedBus;
}

export function broadcastTabSnapshot(channel: string, payload: unknown): void {
  const bus = getSyncBus();
  if (!bus) return;
  try {
    const msg: SyncBusMessage = { type: "snapshot", channel, tabId: TAB_ID, payload, ts: Date.now() };
    bus.postMessage(msg);
  } catch {
    // Ignore closed channel
  }
}

export function subscribeTabSnapshots<T>(channel: string, onSnapshot: (payload: T) => void): () => void {
  const bus = getSyncBus();
  if (!bus) return () => {};
  const handler = (evt: MessageEvent<SyncBusMessage>) => {
    const msg = evt.data;
    if (!msg || msg.tabId === TAB_ID || msg.channel !== channel || msg.type !== "snapshot") return;
    if (msg.payload !== undefined) onSnapshot(msg.payload as T);
  };
  bus.addEventListener("message", handler);
  return () => {
    bus.removeEventListener("message", handler);
  };
}

class TabLeaderElector {
  private lastExternalLeaderAt = new Map<string, number>();
  private heartbeatTimer = new Map<string, ReturnType<typeof setInterval>>();

  constructor() {
    const bus = getSyncBus();
    if (!bus) return;
    bus.addEventListener("message", (evt: MessageEvent<SyncBusMessage>) => {
      const msg = evt.data;
      if (!msg || msg.tabId === TAB_ID) return;
      if (msg.type === "leader_heartbeat") {
        this.lastExternalLeaderAt.set(msg.channel, Date.now());
      } else if (msg.type === "leader_resign") {
        this.lastExternalLeaderAt.delete(msg.channel);
      }
    });
  }

  public isLeader(channel: string): boolean {
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return false;
    const lastOther = this.lastExternalLeaderAt.get(channel) || 0;
    return Date.now() - lastOther > LEADER_LEASE_MS;
  }

  public claim(channel: string): void {
    const bus = getSyncBus();
    if (!bus) return;
    const sendBeat = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      try {
        bus.postMessage({ type: "leader_heartbeat", channel, tabId: TAB_ID, ts: Date.now() } satisfies SyncBusMessage);
      } catch {
        // Ignore
      }
    };
    if (!this.heartbeatTimer.has(channel)) {
      sendBeat();
      const id = setInterval(sendBeat, 5_000);
      this.heartbeatTimer.set(channel, id);
    }
  }

  public release(channel: string): void {
    const id = this.heartbeatTimer.get(channel);
    if (id !== undefined) {
      clearInterval(id);
      this.heartbeatTimer.delete(channel);
    }
    const bus = getSyncBus();
    if (!bus) return;
    try {
      bus.postMessage({ type: "leader_resign", channel, tabId: TAB_ID, ts: Date.now() } satisfies SyncBusMessage);
    } catch {
      // Ignore
    }
  }
}

const leaderElector = new TabLeaderElector();

export interface SseEventHandler {
  event: string;
  onMessage: (data: string) => void;
}

interface SseSingletonEntry {
  url: string;
  source: EventSource | null;
  subscribers: Set<{
    events: SseEventHandler[];
    onStatusChange?: (status: "SSE" | "POLLING") => void;
  }>;
  recoveryTimer: number | undefined;
  lastErrorAt: number;
  pausedForVisibility: boolean;
}

const sseSingletons = new Map<string, SseSingletonEntry>();
let visibilityBound = false;
let cooldownSseBound = false;

function openSingletonSource(entry: SseSingletonEntry): void {
  if (entry.source || entry.subscribers.size === 0) return;
  if (typeof EventSource === "undefined") return;
  if (typeof document !== "undefined" && document.visibilityState === "hidden") {
    entry.pausedForVisibility = true;
    return;
  }
  if (apiClient.isInCooldown()) {
    notifyEntryStatus(entry, "POLLING");
    scheduleSseRecovery(entry);
    return;
  }

  try {
    const es = new EventSource(entry.url);
    entry.source = es;
    entry.pausedForVisibility = false;

    const eventNames = new Set<string>();
    for (const sub of entry.subscribers) {
      for (const h of sub.events) eventNames.add(h.event);
    }

    for (const eventName of eventNames) {
      es.addEventListener(eventName, (evt: MessageEvent) => {
        notifyEntryStatus(entry, "SSE");
        for (const sub of entry.subscribers) {
          for (const h of sub.events) {
            if (h.event === eventName) {
              try {
                h.onMessage(evt.data);
              } catch {
                // Ignore subscriber callback error
              }
            }
          }
        }
      });
    }

    es.onerror = () => {
      // Explicitly close to suppress browser's aggressive 3-second auto-reconnect loop
      closeSingletonSource(entry);
      entry.lastErrorAt = Date.now();
      notifyEntryStatus(entry, "POLLING");
      scheduleSseRecovery(entry);
    };
  } catch {
    closeSingletonSource(entry);
    notifyEntryStatus(entry, "POLLING");
    scheduleSseRecovery(entry);
  }
}

function closeSingletonSource(entry: SseSingletonEntry): void {
  if (entry.source) {
    try {
      entry.source.close();
    } catch {
      // Ignore
    }
    entry.source = null;
  }
}

function notifyEntryStatus(entry: SseSingletonEntry, status: "SSE" | "POLLING"): void {
  for (const sub of entry.subscribers) {
    sub.onStatusChange?.(status);
  }
}

function scheduleSseRecovery(entry: SseSingletonEntry): void {
  if (entry.recoveryTimer !== undefined || entry.subscribers.size === 0) return;
  if (typeof window === "undefined") return;
  const cdMs = apiClient.getCooldownState().remainingSec * 1000;
  const delay = Math.max(SSE_RECOVERY_BACKOFF_MS, cdMs);
  entry.recoveryTimer = window.setTimeout(() => {
    entry.recoveryTimer = undefined;
    if (entry.subscribers.size > 0 && !apiClient.isInCooldown()) {
      openSingletonSource(entry);
    } else if (entry.subscribers.size > 0) {
      scheduleSseRecovery(entry);
    }
  }, delay);
}

function bindGlobalSseLifecycle(): void {
  if (!visibilityBound && typeof document !== "undefined") {
    visibilityBound = true;
    document.addEventListener("visibilitychange", () => {
      for (const entry of sseSingletons.values()) {
        if (document.visibilityState === "hidden") {
          entry.pausedForVisibility = true;
          closeSingletonSource(entry);
        } else if (entry.subscribers.size > 0 && entry.pausedForVisibility) {
          entry.pausedForVisibility = false;
          if (!apiClient.isInCooldown() && Date.now() - entry.lastErrorAt >= SSE_RECOVERY_BACKOFF_MS) {
            openSingletonSource(entry);
          }
        }
      }
    });
  }

  if (!cooldownSseBound) {
    cooldownSseBound = true;
    apiClient.subscribeCooldown((state) => {
      if (state.active) {
        for (const entry of sseSingletons.values()) {
          closeSingletonSource(entry);
          notifyEntryStatus(entry, "POLLING");
          scheduleSseRecovery(entry);
        }
      }
    });
  }
}

export function subscribeSingletonSse(
  url: string,
  events: SseEventHandler[],
  onStatusChange?: (status: "SSE" | "POLLING") => void
): () => void {
  bindGlobalSseLifecycle();
  let entry = sseSingletons.get(url);
  if (!entry) {
    entry = {
      url,
      source: null,
      subscribers: new Set(),
      recoveryTimer: undefined,
      lastErrorAt: 0,
      pausedForVisibility: false,
    };
    sseSingletons.set(url, entry);
  }
  const sub = { events, onStatusChange };
  entry.subscribers.add(sub);

  if (entry.source) {
    onStatusChange?.("SSE");
  } else {
    openSingletonSource(entry);
  }

  return () => {
    entry!.subscribers.delete(sub);
    if (entry!.subscribers.size === 0) {
      if (entry!.recoveryTimer !== undefined) {
        window.clearTimeout(entry!.recoveryTimer);
        entry!.recoveryTimer = undefined;
      }
      closeSingletonSource(entry!);
      sseSingletons.delete(url);
    }
  };
}

export interface UsePolledResourceOptions<T> {
  channel: string;
  enabled: boolean;
  intervalMs?: number;
  fetchImmediate?: boolean;
  fetcher: (signal: AbortSignal) => Promise<T>;
  onData: (data: T, source: "fetch" | "broadcast") => void;
  onError?: (err: unknown) => void;
}

export function usePolledResource<T>({
  channel,
  enabled,
  intervalMs = FALLBACK_POLL_INTERVAL_MS,
  fetchImmediate = true,
  fetcher,
  onData,
  onError,
}: UsePolledResourceOptions<T>): void {
  const fetcherRef = useRef(fetcher);
  const onDataRef = useRef(onData);
  const onErrorRef = useRef(onError);
  fetcherRef.current = fetcher;
  onDataRef.current = onData;
  onErrorRef.current = onError;

  useEffect(() => {
    if (!enabled) return;

    let active = true;
    let pollTimer: number | undefined;
    let activeAbort: AbortController | null = null;
    let inFlight = false;
    let lastAttemptAt = 0;

    const unsubscribeBroadcast = subscribeTabSnapshots<T>(channel, (payload) => {
      if (!active) return;
      onDataRef.current(payload, "broadcast");
    });

    leaderElector.claim(channel);

    const scheduleNext = (customMs?: number) => {
      if (!active) return;
      if (pollTimer !== undefined) window.clearTimeout(pollTimer);
      const cdMs = apiClient.getCooldownState().remainingSec * 1000;
      const delay = Math.max(customMs ?? intervalMs, cdMs);
      pollTimer = window.setTimeout(() => {
        void runPoll(false);
      }, delay);
    };

    const runPoll = async (immediate: boolean) => {
      if (!active || inFlight) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        scheduleNext(intervalMs);
        return;
      }
      if (!immediate && !leaderElector.isLeader(channel)) {
        scheduleNext(intervalMs);
        return;
      }
      if (apiClient.isInCooldown()) {
        scheduleNext(Math.max(intervalMs, apiClient.getCooldownState().remainingSec * 1000));
        return;
      }

      inFlight = true;
      lastAttemptAt = Date.now();
      activeAbort?.abort();
      const controller = new AbortController();
      activeAbort = controller;

      try {
        const result = await fetcherRef.current(controller.signal);
        if (!active || controller.signal.aborted) return;
        onDataRef.current(result, "fetch");
        broadcastTabSnapshot(channel, result);
      } catch (err: any) {
        if (!active || err?.name === "AbortError" || err?.isAborted) return;
        onErrorRef.current?.(err);
      } finally {
        inFlight = false;
        if (activeAbort === controller) activeAbort = null;
        scheduleNext();
      }
    };

    const handleVisibility = () => {
      if (!active) return;
      if (document.visibilityState === "visible") {
        leaderElector.claim(channel);
        if (Date.now() - lastAttemptAt >= intervalMs && !apiClient.isInCooldown()) {
          void runPoll(false);
        }
      } else {
        activeAbort?.abort();
        leaderElector.release(channel);
      }
    };

    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibility);
    }

    if (fetchImmediate) {
      void runPoll(true);
    } else {
      scheduleNext();
    }

    return () => {
      active = false;
      activeAbort?.abort();
      if (pollTimer !== undefined) window.clearTimeout(pollTimer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibility);
      }
      unsubscribeBroadcast();
      leaderElector.release(channel);
    };
  }, [channel, enabled, intervalMs, fetchImmediate]);
}
