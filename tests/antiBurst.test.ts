import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { apiClient, CentralizedApiClient, parseRetryAfterMs } from "../src/services/apiClient";
import {
  runRealSpeedTest,
  SPEEDTEST_MAX_TOTAL_REQUESTS,
  SpeedTestRateLimitError,
} from "../src/services/speedTest";
import { subscribeSingletonSse, SSE_RECOVERY_BACKOFF_MS } from "../src/hooks/usePolledResource";

beforeEach(() => {
  apiClient.clearCooldown();
});

describe("CentralizedApiClient anti-burst safeguards", () => {
  it("collapses simultaneous duplicate GET requests into 1 network call", async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async () => {
      calls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return new Response(JSON.stringify({ success: true, data: { ok: true } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const client = new CentralizedApiClient({ fetchImpl: mockFetch });
    const [a, b, c] = await Promise.all([
      client.request<{ ok: boolean }>("/api/network/telemetry?endpointId=all&window=15m"),
      client.request<{ ok: boolean }>("/api/network/telemetry?window=15m&endpointId=all"),
      client.request<{ ok: boolean }>("/api/network/telemetry?window=15m&endpointId=all"),
    ]);

    assert.equal(calls, 1);
    assert.deepEqual(a, { ok: true });
    assert.deepEqual(b, { ok: true });
    assert.deepEqual(c, { ok: true });
  });

  it("handles plain-text 'Rate exceeded.' HTTP 429 without JSON parse crash and triggers global cooldown", async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async () => {
      calls += 1;
      return new Response("Rate exceeded.", {
        status: 429,
        headers: { "content-type": "text/plain" },
      });
    };

    const client = new CentralizedApiClient({ fetchImpl: mockFetch, random: () => 0.5 });
    let capturedActive = false;
    client.subscribeCooldown((s) => {
      if (s.active) capturedActive = true;
    });

    await assert.rejects(() => client.request("/api/alerts"), /Proxy cooling down/i);
    assert.equal(capturedActive, true);
    assert.equal(client.isInCooldown(), true);
    assert.equal(calls, 1);

    // Subsequent read during cooldown is suppressed without hitting network
    await assert.rejects(() => client.request("/api/threat-intel"), /Proxy cooling down/i);
    assert.equal(calls, 1);
  });

  it("honors Retry-After header (numeric seconds and HTTP-date)", async () => {
    const now = 1_700_000_000_000;
    assert.equal(parseRetryAfterMs("42", now), 42_000);
    const futureDate = new Date(now + 35_000).toUTCString();
    assert.equal(parseRetryAfterMs(futureDate, now), 35_000);

    const client = new CentralizedApiClient({
      now: () => now,
      fetchImpl: async () =>
        new Response("Too Many Requests", {
          status: 429,
          headers: { "Retry-After": "45", "content-type": "text/plain" },
        }),
    });

    await assert.rejects(() => client.request("/api/dashboard/summary"), /45s/);
    assert.equal(client.getCooldownState().remainingSec, 45);
  });

  it("allows bypassCache when not in cooldown and serves stale cache during cooldown", async () => {
    let calls = 0;
    let should429 = false;
    const mockFetch: typeof fetch = async () => {
      calls += 1;
      if (should429) {
        return new Response("Rate exceeded.", { status: 429, headers: { "content-type": "text/plain" } });
      }
      return new Response(JSON.stringify({ success: true, data: { v: calls } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const client = new CentralizedApiClient({ fetchImpl: mockFetch });
    const first = await client.request<{ v: number }>("/api/network/telemetry", { ttlMs: 60_000 });
    assert.equal(first.v, 1);

    const cached = await client.request<{ v: number }>("/api/network/telemetry", { ttlMs: 60_000 });
    assert.equal(cached.v, 1);
    assert.equal(calls, 1);

    const forced = await client.request<{ v: number }>("/api/network/telemetry", {
      bypassCache: true,
      ttlMs: 60_000,
    });
    assert.equal(forced.v, 2);
    assert.equal(calls, 2);

    should429 = true;
    const stale = await client.requestWithMeta<{ v: number }>("/api/network/telemetry", {
      bypassCache: true,
    });
    assert.equal(stale.data.v, 2);
    assert.equal(stale.isStale, true);
    assert.ok(stale.cooldownRemainingSec > 0);
  });
});

describe("Speed test burst protection", () => {
  it("aborts all workers immediately on 429 and never exceeds request ceiling", async () => {
    let calls = 0;
    let dlCalls = 0;
    const controller = new AbortController();

    const mockFetch: typeof fetch = async (input) => {
      calls += 1;
      const url = String(input);
      if (url.includes("/ping")) {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/down")) {
        dlCalls += 1;
        if (dlCalls === 1) {
          return new Response("Rate exceeded.", {
            status: 429,
            headers: { "content-type": "text/plain" },
          });
        }
        await new Promise((r) => setTimeout(r, 15));
        return new Response(new Uint8Array(64 * 1024), { status: 200 });
      }
      return new Response("ok", { status: 200 });
    };

    await assert.rejects(
      () =>
        runRealSpeedTest({
          signal: controller.signal,
          fetchImpl: mockFetch,
          onProgress: () => {},
        }),
      (err: unknown) => err instanceof SpeedTestRateLimitError
    );

    assert.ok(calls <= SPEEDTEST_MAX_TOTAL_REQUESTS, `expected <= ${SPEEDTEST_MAX_TOTAL_REQUESTS}, got ${calls}`);
    assert.ok(dlCalls <= 2, `expected workers to stop immediately on 429, got ${dlCalls} download calls`);
  });

  it("completes within the 12-request budget with custom upload executor", async () => {
    let fetchCalls = 0;
    let uploadCalls = 0;
    const controller = new AbortController();

    const mockFetch: typeof fetch = async (input) => {
      fetchCalls += 1;
      const url = String(input);
      if (url.includes("/ping")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response(new Uint8Array(128 * 1024), { status: 200 });
    };

    const result = await runRealSpeedTest({
      signal: controller.signal,
      fetchImpl: mockFetch,
      uploadChunkImpl: async (_url, payload, _sig, onProg) => {
        uploadCalls += 1;
        onProg(payload.byteLength);
      },
      onProgress: () => {},
    });

    assert.equal(fetchCalls + uploadCalls, result.totalRequests);
    assert.ok(result.totalRequests <= SPEEDTEST_MAX_TOTAL_REQUESTS);
  });

  it("reverts rejected chunk bytes and surfaces the actual upload error", async () => {
    const controller = new AbortController();
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("/ping")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response(new Uint8Array(128 * 1024), { status: 200 });
    };

    await assert.rejects(
      () =>
        runRealSpeedTest({
          signal: controller.signal,
          fetchImpl: mockFetch,
          uploadChunkImpl: async (_url, payload, _sig, onProg) => {
            onProg(payload.byteLength / 2);
            throw new Error("Upload payload too large (HTTP 413)");
          },
          onProgress: () => {},
        }),
      /HTTP 413/
    );
  });

  it("does not send disallowed Cache-Control header on upload XHR requests", async () => {
    const origXhr = (globalThis as any).XMLHttpRequest;
    const recordedHeaders: Array<Array<[string, string]>> = [];

    class MockXHR {
      upload: { onprogress: ((evt: any) => void) | null } = { onprogress: null };
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      ontimeout: (() => void) | null = null;
      onabort: (() => void) | null = null;
      timeout = 0;
      status = 200;
      responseText = "";
      headers: Array<[string, string]> = [];
      open() {}
      setRequestHeader(k: string, v: string) {
        this.headers.push([k.toLowerCase(), v]);
      }
      getResponseHeader() {
        return null;
      }
      abort() {
        this.onabort?.();
      }
      send(payload: Uint8Array) {
        recordedHeaders.push(this.headers);
        this.upload.onprogress?.({ lengthComputable: true, loaded: payload.byteLength });
        globalThis.setTimeout(() => this.onload?.(), 1);
      }
    }

    (globalThis as any).XMLHttpRequest = MockXHR;
    try {
      const controller = new AbortController();
      const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url.includes("/ping")) {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        return new Response(new Uint8Array(128 * 1024), { status: 200 });
      };

      const res = await runRealSpeedTest({
        signal: controller.signal,
        provider: "cloudflare",
        fetchImpl: mockFetch,
        onProgress: () => {},
      });

      assert.ok(res.uploadedBytes > 0);
      assert.ok(recordedHeaders.length > 0);
      for (const hdrs of recordedHeaders) {
        assert.equal(
          hdrs.some(([k]) => k === "cache-control"),
          false,
          "Cache-Control header must not be sent on upload XHR (breaks Cloudflare CORS preflight)"
        );
      }
    } finally {
      (globalThis as any).XMLHttpRequest = origXhr;
    }
  });
});

describe("Singleton SSE lifecycle & visibility guard", () => {
  it("explicitly closes EventSource on error and pauses when document is hidden", () => {
    let createdCount = 0;
    let closedCount = 0;
    const instances: any[] = [];
    const docListeners = new Map<string, Array<() => void>>();

    const origEventSource = (globalThis as any).EventSource;
    const origDocument = (globalThis as any).document;
    const origWindow = (globalThis as any).window;

    class MockEventSource {
      url: string;
      listeners = new Map<string, Array<(evt: any) => void>>();
      onerror: (() => void) | null = null;
      constructor(url: string) {
        this.url = url;
        createdCount += 1;
        instances.push(this);
      }
      addEventListener(name: string, cb: (evt: any) => void) {
        const list = this.listeners.get(name) || [];
        list.push(cb);
        this.listeners.set(name, list);
      }
      close() {
        closedCount += 1;
      }
    }

    const fakeDoc = {
      visibilityState: "visible",
      addEventListener: (name: string, cb: () => void) => {
        const list = docListeners.get(name) || [];
        list.push(cb);
        docListeners.set(name, list);
      },
      removeEventListener: () => {},
    };

    const fakeWindow = {
      setTimeout: (fn: (...args: any[]) => void, ms?: number) => {
        const t = globalThis.setTimeout(fn, ms);
        t.unref?.();
        return t;
      },
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
    };

    (globalThis as any).EventSource = MockEventSource;
    (globalThis as any).document = fakeDoc;
    (globalThis as any).window = fakeWindow;

    const statuses: string[] = [];
    try {
      // Two subscribers to the same SSE URL share one EventSource
      const unsub1 = subscribeSingletonSse("/api/network/stream", [{ event: "telemetry", onMessage: () => {} }], (s) =>
        statuses.push(s)
      );
      const unsub2 = subscribeSingletonSse("/api/network/stream", [{ event: "telemetry", onMessage: () => {} }]);
      assert.equal(createdCount, 1);

      // Simulated SSE error explicitly closes source and switches to POLLING fallback
      instances[0].onerror?.();
      assert.equal(closedCount, 1);
      assert.ok(statuses.includes("POLLING"));
      assert.ok(SSE_RECOVERY_BACKOFF_MS >= 60_000);

      // Hiding document triggers no reconnect
      fakeDoc.visibilityState = "hidden";
      (docListeners.get("visibilitychange") || []).forEach((fn) => fn());
      assert.equal(createdCount, 1);

      unsub1();
      unsub2();
    } finally {
      (globalThis as any).EventSource = origEventSource;
      (globalThis as any).document = origDocument;
      (globalThis as any).window = origWindow;
    }
  });
});
