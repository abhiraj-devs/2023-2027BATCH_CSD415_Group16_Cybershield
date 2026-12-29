import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Gauge,
  Play,
  RotateCcw,
  Square,
  AlertTriangle,
  Wifi,
} from "lucide-react";
import {
  runRealSpeedTest,
  SpeedTestPhase,
  SpeedTestProgress,
  SpeedTestProvider,
  SpeedTestRateLimitError,
  SpeedTestSample,
  SPEEDTEST_RATE_LIMIT_COOLDOWN_SEC,
} from "../../services/speedTest";
import { recordSpeedTestResult } from "../../services/api";

const GAUGE_STOPS = [0, 5, 10, 25, 50, 100, 250, 500, 1000];
const GAUGE_LABELS = ["0", "5", "10", "25", "50", "100", "250", "500", "1G"];
const START_ANGLE = -210; // degrees
const END_ANGLE = 30; // degrees (240 deg total sweep)
const SWEEP = END_ANGLE - START_ANGLE;

function speedToRatio(mbps: number): number {
  const value = Math.max(0, mbps);
  const maxStop = GAUGE_STOPS[GAUGE_STOPS.length - 1];
  if (value >= maxStop) return 1;
  for (let i = 0; i < GAUGE_STOPS.length - 1; i++) {
    const lo = GAUGE_STOPS[i];
    const hi = GAUGE_STOPS[i + 1];
    if (value >= lo && value <= hi) {
      const segRatio = (value - lo) / (hi - lo);
      return (i + segRatio) / (GAUGE_STOPS.length - 1);
    }
  }
  return 0;
}

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = (angleDeg * Math.PI) / 180;
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function describeArc(cx: number, cy: number, r: number, startAngle: number, endAngle: number) {
  const start = polarToCartesian(cx, cy, r, startAngle);
  const end = polarToCartesian(cx, cy, r, endAngle);
  const largeArcFlag = endAngle - startAngle <= 180 ? "0" : "1";
  return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${largeArcFlag} 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
}

function formatMbps(value: number | null): string {
  if (value === null) return "--";
  if (value >= 100) return value.toFixed(0);
  return value.toFixed(1);
}

function formatBytesMB(bytes: number): string {
  if (bytes <= 0) return "0.0 MB";
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function getPhaseAccent(phase: SpeedTestPhase): {
  stroke: string;
  glow: string;
  text: string;
  bar: string;
} {
  switch (phase) {
    case "ping":
      return {
        stroke: "#f59e0b",
        glow: "rgba(245, 158, 11, 0.35)",
        text: "text-amber-400",
        bar: "bg-amber-500",
      };
    case "upload":
      return {
        stroke: "#10b981",
        glow: "rgba(16, 185, 129, 0.35)",
        text: "text-emerald-400",
        bar: "bg-emerald-500",
      };
    case "download":
      return {
        stroke: "#3b82f6",
        glow: "rgba(59, 130, 246, 0.35)",
        text: "text-blue-400",
        bar: "bg-blue-500",
      };
    case "completed":
      return {
        stroke: "#22d3ee",
        glow: "rgba(34, 211, 238, 0.25)",
        text: "text-cyan-400",
        bar: "bg-cyan-500",
      };
    case "error":
      return {
        stroke: "#f43f5e",
        glow: "rgba(244, 63, 94, 0.25)",
        text: "text-rose-400",
        bar: "bg-rose-500",
      };
    default:
      return {
        stroke: "#3f3f46",
        glow: "rgba(63, 63, 70, 0.15)",
        text: "text-zinc-400",
        bar: "bg-zinc-600",
      };
  }
}

const INITIAL_PROGRESS: SpeedTestProgress = {
  phase: "idle",
  progress: 0,
  liveMbps: 0,
  pingMs: null,
  minPingMs: null,
  jitterMs: null,
  downloadMbps: null,
  uploadMbps: null,
  peakDownloadMbps: 0,
  peakUploadMbps: 0,
  downloadedBytes: 0,
  uploadedBytes: 0,
  pingSamples: [],
  samples: [],
  statusText: "Ready to measure latency, download, and upload throughput",
};

function ThroughputSparkline({ samples }: { samples: SpeedTestSample[] }) {
  const dlPoints = useMemo(() => samples.filter((s) => s.phase === "download"), [samples]);
  const ulPoints = useMemo(() => samples.filter((s) => s.phase === "upload"), [samples]);

  const maxMbps = useMemo(() => {
    const peak = samples.reduce((m, s) => (s.mbps > m ? s.mbps : m), 0);
    return Math.max(10, peak * 1.15);
  }, [samples]);

  const buildPath = (pts: SpeedTestSample[], width: number, height: number) => {
    if (pts.length === 0) return { line: "", area: "" };
    const pad = 4;
    const usableW = width - pad * 2;
    const usableH = height - pad * 2;
    const coords = pts.map((p, idx) => {
      const x = pad + (pts.length === 1 ? usableW : (idx / (pts.length - 1)) * usableW);
      const y = height - pad - (Math.min(p.mbps, maxMbps) / maxMbps) * usableH;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const line = `M ${coords.join(" L ")}`;
    const firstX = coords[0].split(",")[0];
    const lastX = coords[coords.length - 1].split(",")[0];
    const area = `${line} L ${lastX},${height - pad} L ${firstX},${height - pad} Z`;
    return { line, area };
  };

  const w = 320;
  const h = 68;
  const dl = buildPath(dlPoints, w, h);
  const ul = buildPath(ulPoints, w, h);

  return (
    <div className="rounded-lg bg-[#141416] border border-zinc-800/70 p-3">
      <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500 mb-1.5">
        <span className="uppercase tracking-wider">Throughput Curve</span>
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1 text-blue-400">
            <span className="w-1.5 h-1.5 rounded-full bg-blue-500" />
            DOWN
          </span>
          <span className="flex items-center gap-1 text-emerald-400">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
            UP
          </span>
        </div>
      </div>

      {samples.length === 0 ? (
        <div className="h-[68px] flex items-center justify-center text-[11px] font-mono text-zinc-600">
          Start test to plot real-time download &amp; upload curves
        </div>
      ) : (
        <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[68px] overflow-visible">
          <defs>
            <linearGradient id="stDlGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.3" />
              <stop offset="100%" stopColor="#3b82f6" stopOpacity="0" />
            </linearGradient>
            <linearGradient id="stUlGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10b981" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0" />
            </linearGradient>
          </defs>
          <line x1="4" y1={h / 2} x2={w - 4} y2={h / 2} stroke="#27272a" strokeDasharray="3 3" strokeWidth="1" />
          {dl.area && <path d={dl.area} fill="url(#stDlGrad)" />}
          {dl.line && <path d={dl.line} fill="none" stroke="#3b82f6" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />}
          {ul.area && <path d={ul.area} fill="url(#stUlGrad)" />}
          {ul.line && <path d={ul.line} fill="none" stroke="#10b981" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />}
        </svg>
      )}
    </div>
  );
}

interface SpeedTestHistoryItem {
  id: string;
  timestamp: string;
  provider: "local" | "cloudflare";
  downloadMbps: number;
  uploadMbps: number;
  pingMs: number;
  jitterMs: number;
}

interface SpeedTestPanelProps {
  recentTests?: SpeedTestHistoryItem[];
  onTestCompleted?: (updatedSnapshot?: any) => void;
}

export default function SpeedTestPanel({ recentTests = [], onTestCompleted }: SpeedTestPanelProps) {
  const [state, setState] = useState<SpeedTestProgress>(INITIAL_PROGRESS);
  const [provider, setProvider] = useState<SpeedTestProvider>("local");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [durationSec, setDurationSec] = useState<number | null>(null);
  const [cooldownRemaining, setCooldownRemaining] = useState<number>(0);
  const abortRef = useRef<AbortController | null>(null);

  const isRunning =
    state.phase === "ping" || state.phase === "download" || state.phase === "upload";

  useEffect(() => {
    if (cooldownRemaining <= 0) return;
    const id = window.setInterval(() => {
      setCooldownRemaining((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [cooldownRemaining]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const handleStart = async () => {
    if (isRunning || cooldownRemaining > 0) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setErrorMsg(null);
    setDurationSec(null);
    setState({ ...INITIAL_PROGRESS, phase: "ping", statusText: "Connecting to speed test server..." });

    try {
      const result = await runRealSpeedTest({
        signal: controller.signal,
        provider,
        onRateLimit: (sec) => setCooldownRemaining(sec),
        onProgress: (next) => {
          if (!controller.signal.aborted) {
            setState(next);
          }
        },
      });
      if (!controller.signal.aborted) {
        setDurationSec(Number((result.testDurationMs / 1000).toFixed(1)));
        setState((prev) => ({
          ...prev,
          phase: "completed",
          progress: 100,
          liveMbps: 0,
          pingMs: result.pingMs,
          minPingMs: result.minPingMs,
          jitterMs: result.jitterMs,
          downloadMbps: result.downloadMbps,
          uploadMbps: result.uploadMbps,
          peakDownloadMbps: result.peakDownloadMbps,
          peakUploadMbps: result.peakUploadMbps,
          downloadedBytes: result.downloadedBytes,
          uploadedBytes: result.uploadedBytes,
          pingSamples: result.pingSamples,
          samples: result.samples,
          statusText: "Measurement complete",
        }));
        try {
          const saved = await recordSpeedTestResult({
            provider: result.provider,
            downloadMbps: result.downloadMbps,
            uploadMbps: result.uploadMbps,
            peakDownloadMbps: result.peakDownloadMbps,
            peakUploadMbps: result.peakUploadMbps,
            pingMs: result.pingMs,
            jitterMs: result.jitterMs,
          });
          onTestCompleted?.(saved?.snapshot);
        } catch {
          // Recording telemetry is best-effort
        }
      }
    } catch (err: any) {
      if (err instanceof SpeedTestRateLimitError || err?.name === "SpeedTestRateLimitError") {
        const sec = err?.retryAfterSec || SPEEDTEST_RATE_LIMIT_COOLDOWN_SEC;
        setCooldownRemaining(sec);
        setErrorMsg(`Speed test stopped — rate limit hit. Wait ~${sec}s before retrying.`);
        setState((prev) => ({
          ...prev,
          phase: "error",
          liveMbps: 0,
          statusText: "Stopped (rate limit)",
        }));
      } else if (err?.name === "AbortError" || controller.signal.aborted) {
        setState((prev) => ({
          ...prev,
          phase: "cancelled",
          liveMbps: 0,
          statusText: "Test cancelled",
        }));
      } else {
        const message = err?.message || "Unable to complete speed test against server.";
        setErrorMsg(message);
        setState((prev) => ({
          ...prev,
          phase: "error",
          liveMbps: 0,
          statusText: "Speed test failed",
        }));
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
    }
  };

  const handleCancel = () => {
    abortRef.current?.abort();
  };

  const accent = getPhaseAccent(state.phase);

  // What number to display inside the speedometer
  const gaugeMbps =
    state.phase === "download" || state.phase === "upload"
      ? state.liveMbps
      : state.phase === "completed" && state.downloadMbps !== null
      ? state.downloadMbps
      : 0;

  const gaugeRatio = speedToRatio(gaugeMbps);
  const cx = 120;
  const cy = 112;
  const radius = 88;
  const bgArc = describeArc(cx, cy, radius, START_ANGLE, END_ANGLE);
  const activeEndAngle = START_ANGLE + SWEEP * gaugeRatio;
  const activeArc = gaugeRatio > 0.002 ? describeArc(cx, cy, radius, START_ANGLE, activeEndAngle) : "";
  const needleTip = polarToCartesian(cx, cy, radius - 16, activeEndAngle);
  const needleTail = polarToCartesian(cx, cy, 12, activeEndAngle + 180);

  const totalTransferred = state.downloadedBytes + state.uploadedBytes;

  return (
    <div className="p-5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <Gauge size={18} className="text-blue-400 shrink-0" />
            <h3 className="text-sm font-bold font-mono text-zinc-100">
              Network Speed Test
            </h3>
            {isRunning && (
              <span className={`text-[10px] font-mono uppercase tracking-wider ${accent.text}`}>
                {state.phase}...
              </span>
            )}
          </div>
          <p className="text-[11px] text-zinc-500 mt-1">
            Real multi-stream incompressible throughput &amp; latency test between your browser and this CyberShield server.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="flex items-center rounded-lg bg-[#141416] border border-zinc-800 p-0.5 text-[10px] font-mono">
            <button
              type="button"
              disabled={isRunning}
              onClick={() => setProvider("local")}
              className={`px-2.5 py-1.5 rounded-md transition-colors cursor-pointer disabled:opacity-50 ${
                provider === "local" ? "bg-zinc-200 text-zinc-950 font-bold" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Local Server
            </button>
            <button
              type="button"
              disabled={isRunning}
              onClick={() => setProvider("cloudflare")}
              className={`px-2.5 py-1.5 rounded-md transition-colors cursor-pointer disabled:opacity-50 ${
                provider === "cloudflare" ? "bg-zinc-200 text-zinc-950 font-bold" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Cloudflare
            </button>
          </div>
          {isRunning ? (
            <button
              onClick={handleCancel}
              className="px-4 py-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 font-bold text-xs font-mono flex items-center gap-2 cursor-pointer transition-colors uppercase tracking-wide"
            >
              <Square size={12} className="fill-current" />
              <span>STOP</span>
            </button>
          ) : (
            <button
              onClick={handleStart}
              disabled={cooldownRemaining > 0}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-zinc-800 disabled:border-zinc-700 disabled:text-zinc-400 text-white border border-blue-500/50 font-bold text-xs font-mono flex items-center gap-2 cursor-pointer disabled:cursor-not-allowed transition-colors uppercase tracking-wide shadow-sm"
            >
              {state.phase === "completed" || state.phase === "error" || state.phase === "cancelled" ? (
                <RotateCcw size={13} />
              ) : (
                <Play size={12} className="fill-current" />
              )}
              <span>
                {cooldownRemaining > 0
                  ? `WAIT ${cooldownRemaining}S`
                  : state.phase === "idle"
                  ? "START SPEED TEST"
                  : "RUN AGAIN"}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* Progress Bar */}
      <div className="space-y-1.5">
        <div className="w-full h-1 bg-zinc-800/80 rounded-full overflow-hidden">
          <div
            className={`h-full transition-all duration-150 ${accent.bar}`}
            style={{ width: `${state.phase === "completed" ? 100 : state.progress}%` }}
          />
        </div>
        <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500">
          <span>{state.statusText}</span>
          <span>
            {state.phase === "ping"
              ? "STEP 1 / 3"
              : state.phase === "download"
              ? "STEP 2 / 3"
              : state.phase === "upload"
              ? "STEP 3 / 3"
              : state.phase === "completed"
              ? durationSec !== null
                ? `DONE IN ${durationSec}s`
                : "DONE"
              : "MULTI-STREAM"}
          </span>
        </div>
      </div>

      {/* Error Banner */}
      {errorMsg && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300 font-mono">
          <AlertTriangle size={15} className="shrink-0 mt-0.5 text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
        {/* Left: SVG Arc Speedometer */}
        <div className="lg:col-span-5 flex flex-col items-center justify-center">
          <div className="relative w-full max-w-[280px]">
            <svg viewBox="0 0 240 190" className="w-full h-auto overflow-visible">
              {/* Background Track */}
              <path
                d={bgArc}
                fill="none"
                stroke="#27272a"
                strokeWidth="12"
                strokeLinecap="round"
              />

              {/* Tick labels */}
              {GAUGE_STOPS.map((stop, idx) => {
                const ratio = idx / (GAUGE_STOPS.length - 1);
                const angle = START_ANGLE + SWEEP * ratio;
                const inner = polarToCartesian(cx, cy, radius - 10, angle);
                const outer = polarToCartesian(cx, cy, radius - 16, angle);
                const labelPos = polarToCartesian(cx, cy, radius + 16, angle);
                return (
                  <g key={stop}>
                    <line
                      x1={inner.x}
                      y1={inner.y}
                      x2={outer.x}
                      y2={outer.y}
                      stroke="#52525b"
                      strokeWidth="1.25"
                    />
                    <text
                      x={labelPos.x}
                      y={labelPos.y + 3}
                      textAnchor="middle"
                      fill="#71717a"
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {GAUGE_LABELS[idx]}
                    </text>
                  </g>
                );
              })}

              {/* Active Arc */}
              {activeArc && (
                <path
                  d={activeArc}
                  fill="none"
                  stroke={accent.stroke}
                  strokeWidth="12"
                  strokeLinecap="round"
                  style={{ filter: `drop-shadow(0 0 8px ${accent.glow})` }}
                />
              )}

              {/* Needle */}
              {(state.phase === "download" || state.phase === "upload" || state.phase === "completed") && (
                <g>
                  <line
                    x1={needleTail.x}
                    y1={needleTail.y}
                    x2={needleTip.x}
                    y2={needleTip.y}
                    stroke="#f4f4f5"
                    strokeWidth="2.5"
                    strokeLinecap="round"
                  />
                  <circle cx={cx} cy={cy} r="5.5" fill="#18181b" stroke="#f4f4f5" strokeWidth="2" />
                </g>
              )}

              {/* Center Readout */}
              <text
                x={cx}
                y={cy + 36}
                textAnchor="middle"
                fill="#f4f4f5"
                fontSize="28"
                fontWeight="700"
                fontFamily="monospace"
              >
                {state.phase === "ping"
                  ? state.pingMs !== null
                    ? state.pingMs.toFixed(0)
                    : "..."
                  : state.phase === "idle"
                  ? "--"
                  : formatMbps(gaugeMbps)}
              </text>
              <text
                x={cx}
                y={cy + 52}
                textAnchor="middle"
                fill="#71717a"
                fontSize="10"
                fontFamily="monospace"
              >
                {state.phase === "ping"
                  ? "MS PING"
                  : state.phase === "completed"
                  ? "MBPS DOWN"
                  : "MBPS"}
              </text>
            </svg>
          </div>
        </div>

        {/* Right: Metrics + Sparkline */}
        <div className="lg:col-span-7 space-y-3">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            {/* Ping */}
            <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70">
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-zinc-500 uppercase">
                <Wifi size={11} className="text-amber-400" />
                <span>Ping</span>
              </div>
              <div className="text-lg font-bold font-mono text-zinc-100 mt-1">
                {state.pingMs !== null ? `${state.pingMs.toFixed(1)}` : "--"}
                <span className="text-[10px] font-normal text-zinc-500 ml-1">ms</span>
              </div>
              <div className="text-[10px] font-mono text-zinc-600 mt-0.5">
                {state.minPingMs !== null ? `min ${state.minPingMs.toFixed(1)} ms` : "median RTT"}
              </div>
            </div>

            {/* Jitter */}
            <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70">
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-zinc-500 uppercase">
                <Activity size={11} className="text-purple-400" />
                <span>Jitter</span>
              </div>
              <div className="text-lg font-bold font-mono text-zinc-100 mt-1">
                {state.jitterMs !== null ? `${state.jitterMs.toFixed(1)}` : "--"}
                <span className="text-[10px] font-normal text-zinc-500 ml-1">ms</span>
              </div>
              <div className="text-[10px] font-mono text-zinc-600 mt-0.5">
                {state.pingSamples.length > 0 ? `${state.pingSamples.length} samples` : "RTT variance"}
              </div>
            </div>

            {/* Download */}
            <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70">
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-zinc-500 uppercase">
                <ArrowDown size={11} className="text-blue-400" />
                <span>Download</span>
              </div>
              <div className="text-lg font-bold font-mono text-zinc-100 mt-1">
                {state.downloadMbps !== null
                  ? formatMbps(state.downloadMbps)
                  : state.phase === "download"
                  ? formatMbps(state.liveMbps)
                  : "--"}
                <span className="text-[10px] font-normal text-zinc-500 ml-1">Mbps</span>
              </div>
              <div className="text-[10px] font-mono text-zinc-600 mt-0.5">
                {state.peakDownloadMbps > 0 ? `peak ${formatMbps(state.peakDownloadMbps)}` : "2 streams"}
              </div>
            </div>

            {/* Upload */}
            <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70">
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-zinc-500 uppercase">
                <ArrowUp size={11} className="text-emerald-400" />
                <span>Upload</span>
              </div>
              <div className="text-lg font-bold font-mono text-zinc-100 mt-1">
                {state.uploadMbps !== null
                  ? formatMbps(state.uploadMbps)
                  : state.phase === "upload"
                  ? formatMbps(state.liveMbps)
                  : "--"}
                <span className="text-[10px] font-normal text-zinc-500 ml-1">Mbps</span>
              </div>
              <div className="text-[10px] font-mono text-zinc-600 mt-0.5">
                {state.peakUploadMbps > 0 ? `peak ${formatMbps(state.peakUploadMbps)}` : "2 streams"}
              </div>
            </div>
          </div>

          <ThroughputSparkline samples={state.samples} />

          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-zinc-500 px-0.5">
            <span>
              DATA USED: <span className="text-zinc-300">{formatBytesMB(totalTransferred)}</span>
              {totalTransferred > 0 && (
                <span className="text-zinc-600">
                  {" "}
                  ({formatBytesMB(state.downloadedBytes)} down / {formatBytesMB(state.uploadedBytes)} up)
                </span>
              )}
            </span>
            <span>TARGET: {provider === "cloudflare" ? "CLOUDFLARE EDGE" : "LOCAL EXPRESS"}</span>
          </div>
        </div>
      </div>

      {recentTests.length > 0 && (
        <div className="pt-3 border-t border-zinc-800/80">
          <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-2">
            Recent Measurements
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {recentTests.slice(0, 6).map((t) => (
              <div
                key={t.id}
                className="px-3 py-2 rounded-lg bg-[#141416] border border-zinc-800/70 flex items-center justify-between text-[11px] font-mono"
              >
                <div>
                  <span className="text-blue-400 font-bold">↓ {t.downloadMbps.toFixed(1)}</span>
                  <span className="text-zinc-600 mx-1">/</span>
                  <span className="text-emerald-400 font-bold">↑ {t.uploadMbps.toFixed(1)}</span>
                  <span className="text-zinc-500 ml-1">Mbps</span>
                </div>
                <div className="text-[10px] text-zinc-500 text-right">
                  <div>{t.pingMs.toFixed(0)}ms • {t.provider === "cloudflare" ? "CF" : "Local"}</div>
                  <div>{new Date(t.timestamp).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" })}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
