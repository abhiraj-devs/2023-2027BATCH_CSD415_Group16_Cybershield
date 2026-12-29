import React, { useState, useEffect, useRef, useMemo } from "react";
import {
  Radio,
  RefreshCw,
  Activity,
  Globe,
  ArrowUpRight,
  Pause,
  Play,
  SlidersHorizontal,
  Copy,
  Check,
  Search,
  CheckCircle2,
  Flag,
  PieChart as PieChartIcon,
  BarChart3,
  AlertTriangle,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ReferenceLine,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import {
  fetchNetworkTelemetry,
  acknowledgeNetworkAnomaly,
  updateNetworkThresholds,
  toggleNetworkDemoMode,
  reportNetworkIoc,
} from "../../services/api";
import {
  subscribeSingletonSse,
  usePolledResource,
  broadcastTabSnapshot,
  FALLBACK_POLL_INTERVAL_MS,
} from "../../hooks/usePolledResource";
import { useAuth } from "../../context/AuthContext";
import SpeedTestPanel from "./SpeedTestPanel";

interface NetworkViewProps {
  onScanInThreatIntel?: (ip: string) => void;
}

const PROTO_COLORS = ["#10b981", "#3b82f6", "#f59e0b", "#a855f7", "#06b6d4", "#ec4899", "#71717a"];

const BandwidthTooltip = ({ active, payload }: any) => {
  if (!active || !payload || payload.length === 0) return null;
  const row = payload[0]?.payload;
  if (!row) return null;
  return (
    <div className="bg-[#111113] border border-zinc-700/80 rounded-lg p-3 shadow-xl text-xs font-mono space-y-1">
      <div className="text-zinc-300 font-bold border-b border-zinc-800 pb-1 flex items-center justify-between gap-4">
        <span>{row.timeLabel}</span>
        <span className="text-[10px] text-zinc-500 uppercase">
          {row.isSimulated ? "SIMULATION" : row.sourceMode?.replace(/_/g, " ") || "LIVE"}
        </span>
      </div>
      <div className="text-emerald-400">
        Ingress: <span className="text-zinc-100 font-bold">{Number(row.rxMbps).toFixed(2)} Mbps</span>
      </div>
      <div className="text-amber-400">
        Egress: <span className="text-zinc-100 font-bold">{Number(row.txMbps).toFixed(2)} Mbps</span>
      </div>
      <div className="text-zinc-400">
        PPS: <span className="text-zinc-100 font-bold">{row.pps ?? 0}</span>
      </div>
    </div>
  );
};

export default function NetworkView({ onScanInThreatIntel }: NetworkViewProps) {
  const { user, isAdmin, isReadOnly } = useAuth();
  const userEmail = user?.email || "";
  const canMutate = Boolean(user && !isReadOnly);

  const [windowRange, setWindowRange] = useState<"5m" | "15m" | "1h">("15m");
  const [selectedEndpoint, setSelectedEndpoint] = useState<string>("all");
  const [paused, setPaused] = useState(false);
  const [isHoveringChart, setIsHoveringChart] = useState(false);
  const [loading, setLoading] = useState(false);
  const [connectionMode, setConnectionMode] = useState<"CONNECTING" | "SSE" | "POLLING" | "OFFLINE">("CONNECTING");
  const [protoChartMode, setProtoChartMode] = useState<"bars" | "donut">("bars");
  const [trafficFilter, setTrafficFilter] = useState<"ALL" | "FLAGGED" | "TOR" | "IOC" | "ANOMALIES">("ALL");
  const [searchTerm, setSearchTerm] = useState("");
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [showThresholds, setShowThresholds] = useState(false);
  const [egressCapDraft, setEgressCapDraft] = useState("85");
  const [stdDevDraft, setStdDevDraft] = useState("3");

  const [snapshot, setSnapshot] = useState<any>({
    summary: {
      activeConns: 0,
      listenConns: 0,
      establishedConns: 0,
      currentMbps: 0,
      peakMbps: 0,
      peakAt: null,
      ingressMbps: 0,
      egressMbps: 0,
      pps: 0,
      anomaliesDetected: 0,
      sourceMode: "SPEED_TEST_ONLY",
      demoMode: false,
      lastUpdated: null,
    },
    thresholds: { egressCapMbps: 85, stdDevMultiplier: 3, watchedPorts: [] },
    endpoints: [],
    bandwidthHistory: [],
    protocols: [],
    recentTraffic: [],
    anomalies: [],
    speedTests: [],
    torListStatus: { count: 0, updatedAt: null, status: "LOADING" },
  });

  const [frozenHistory, setFrozenHistory] = useState<any[]>([]);
  const speedTestRef = useRef<HTMLDivElement>(null);
  const feedRef = useRef<HTMLDivElement>(null);
  const pausedRef = useRef(paused);
  const hoverRef = useRef(isHoveringChart);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    hoverRef.current = isHoveringChart;
  }, [isHoveringChart]);

  const showTempNotice = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => setNotice(null), 3500);
  };

  const applySnapshot = (data: any) => {
    if (!data || typeof data !== "object") return;
    setSnapshot(data);
    if (!pausedRef.current && !hoverRef.current && Array.isArray(data.bandwidthHistory)) {
      setFrozenHistory(data.bandwidthHistory);
    }
    if (data.thresholds && !showThresholds) {
      setEgressCapDraft(String(data.thresholds.egressCapMbps ?? 85));
      setStdDevDraft(String(data.thresholds.stdDevMultiplier ?? 3));
    }
  };

  const inFlightRef = useRef(false);
  const lastManualRefreshRef = useRef(0);
  const activeAbortRef = useRef<AbortController | null>(null);
  const useSseChannel = windowRange === "15m" && selectedEndpoint === "all";
  const channelName = `network_telemetry:${windowRange}:${selectedEndpoint}`;

  const loadSnapshot = async (force = false) => {
    if (inFlightRef.current) return false;
    if (force && Date.now() - lastManualRefreshRef.current < 3_000) {
      return false;
    }
    if (force) lastManualRefreshRef.current = Date.now();

    inFlightRef.current = true;
    activeAbortRef.current?.abort();
    const controller = new AbortController();
    activeAbortRef.current = controller;
    setLoading(true);
    try {
      const data = await fetchNetworkTelemetry(
        windowRange,
        selectedEndpoint,
        userEmail || undefined,
        force,
        controller.signal
      );
      if (controller.signal.aborted) return false;
      applySnapshot(data);
      broadcastTabSnapshot(channelName, data);
      setConnectionMode((prev) => (prev === "SSE" ? "SSE" : "POLLING"));
      return true;
    } catch (err: any) {
      if (err?.name === "AbortError" || err?.isAborted || controller.signal.aborted) {
        return false;
      }
      const msg = String(err?.message || "");
      if (!/429|rate exceeded|too many|cooldown/i.test(msg)) {
        setConnectionMode("OFFLINE");
      }
      return false;
    } finally {
      inFlightRef.current = false;
      if (activeAbortRef.current === controller) activeAbortRef.current = null;
      setLoading(false);
    }
  };

  // Mutually exclusive transport: singleton SSE for default live view OR 30s visibility-aware polling
  useEffect(() => {
    if (!useSseChannel) {
      setConnectionMode("POLLING");
      return;
    }
    const unsubscribe = subscribeSingletonSse(
      "/api/network/stream",
      [
        {
          event: "telemetry",
          onMessage: (raw) => {
            if (pausedRef.current) return;
            try {
              const parsed = JSON.parse(raw);
              applySnapshot(parsed);
              broadcastTabSnapshot(channelName, parsed);
            } catch {
              // Ignore malformed SSE payload
            }
          },
        },
      ],
      (status) => setConnectionMode(status)
    );
    return () => {
      unsubscribe();
      activeAbortRef.current?.abort();
    };
  }, [useSseChannel, channelName]);

  usePolledResource({
    channel: channelName,
    enabled: !useSseChannel || connectionMode === "POLLING",
    intervalMs: FALLBACK_POLL_INTERVAL_MS,
    fetchImmediate: true,
    fetcher: (signal) =>
      fetchNetworkTelemetry(windowRange, selectedEndpoint, userEmail || undefined, false, signal),
    onData: (data) => {
      if (!pausedRef.current) applySnapshot(data);
    },
    onError: (err: any) => {
      const msg = String(err?.message || "");
      if (!/429|rate exceeded|too many|cooldown/i.test(msg)) {
        setConnectionMode("OFFLINE");
      }
    },
  });

  const handleTogglePause = () => {
    setPaused((prev) => {
      const next = !prev;
      if (!next) {
        setFrozenHistory(Array.isArray(snapshot.bandwidthHistory) ? snapshot.bandwidthHistory : []);
      }
      return next;
    });
  };

  const handleCopyIp = (ip: string) => {
    navigator.clipboard.writeText(ip).catch(() => {});
    setCopiedIp(ip);
    window.setTimeout(() => setCopiedIp(null), 1500);
  };

  const handleAckAnomaly = async (id: string) => {
    if (!canMutate) {
      showTempNotice("Sign in as an Analyst or Admin to acknowledge anomalies.");
      return;
    }
    try {
      const updated = await acknowledgeNetworkAnomaly(id, userEmail);
      setSnapshot((prev: any) => {
        const nextAnomalies = (prev.anomalies || []).map((a: any) => (a.id === id ? { ...a, ...updated, acknowledged: true } : a));
        const unack = nextAnomalies.filter((a: any) => !a.acknowledged).length;
        return {
          ...prev,
          anomalies: nextAnomalies,
          summary: { ...(prev.summary || {}), anomaliesDetected: unack },
        };
      });
      showTempNotice("Anomaly acknowledged.");
    } catch (err: any) {
      showTempNotice(err?.message || "Failed to acknowledge anomaly.");
    }
  };

  const handleReportIoc = async (ip: string, reason: string) => {
    if (!canMutate) {
      showTempNotice("Analyst or Admin role required to report indicators to Threat Intelligence.");
      return;
    }
    try {
      await reportNetworkIoc(ip, reason, userEmail);
      setSnapshot((prev: any) => ({
        ...prev,
        recentTraffic: (prev.recentTraffic || []).map((r: any) =>
          r.remoteIp === ip ? { ...r, isIocMatch: true, risk: r.risk === "CLEAN" ? "HIGH" : r.risk } : r
        ),
      }));
      showTempNotice(`Flagged ${ip} to Threat Intelligence.`);
    } catch (err: any) {
      showTempNotice(err?.message || "Failed to report IOC.");
    }
  };

  const handleToggleDemo = async () => {
    if (!isAdmin || !userEmail) return;
    try {
      const next = !snapshot.summary?.demoMode;
      const res = await toggleNetworkDemoMode(next, userEmail);
      if (res?.snapshot) {
        applySnapshot(res.snapshot);
      } else {
        setSnapshot((prev: any) => ({
          ...prev,
          summary: {
            ...(prev.summary || {}),
            demoMode: next,
            sourceMode: next ? "SIMULATION_DEMO" : prev.summary?.sourceMode,
          },
        }));
      }
      showTempNotice(next ? "Simulation replay enabled (SIMULATION tagged)." : "Simulation replay stopped.");
    } catch (err: any) {
      showTempNotice(err?.message || "Unable to toggle simulation replay.");
    }
  };

  const handleSaveThresholds = async () => {
    if (!isAdmin || !userEmail) return;
    const egressCapMbps = Number(egressCapDraft);
    const stdDevMultiplier = Number(stdDevDraft);
    if (!Number.isFinite(egressCapMbps) || egressCapMbps < 5) {
      showTempNotice("Egress cap must be at least 5 Mbps.");
      return;
    }
    try {
      const updated = await updateNetworkThresholds({ egressCapMbps, stdDevMultiplier }, userEmail);
      setSnapshot((prev: any) => ({ ...prev, thresholds: updated || { ...prev.thresholds, egressCapMbps, stdDevMultiplier } }));
      setShowThresholds(false);
      showTempNotice(`Updated thresholds: cap ${egressCapMbps} Mbps, σ×${stdDevMultiplier}.`);
    } catch (err: any) {
      showTempNotice(err?.message || "Failed to update thresholds.");
    }
  };

  const summary = snapshot.summary || {};
  const chartData = frozenHistory.length > 0 ? frozenHistory : snapshot.bandwidthHistory || [];
  const egressCap = Number(snapshot.thresholds?.egressCapMbps) || 85;
  const maxChartY = useMemo(() => {
    const peak = chartData.reduce((m: number, p: any) => Math.max(m, Number(p.rxMbps) || 0, Number(p.txMbps) || 0), 0);
    return Math.max(10, peak * 1.15);
  }, [chartData]);
  const showThresholdLine = maxChartY >= egressCap * 0.7 || summary.egressMbps >= egressCap * 0.7;

  const filteredTraffic = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return (snapshot.recentTraffic || []).filter((row: any) => {
      if (trafficFilter === "FLAGGED" && row.risk === "CLEAN") return false;
      if (trafficFilter === "TOR" && !row.isTorExit) return false;
      if (trafficFilter === "IOC" && !row.isIocMatch) return false;
      if (q) {
        const hay = `${row.remoteIp} ${row.remotePort} ${row.protocol} ${row.hostname} ${row.eventType} ${row.processName || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [snapshot.recentTraffic, trafficFilter, searchTerm]);

  const filteredAnomalies = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return (snapshot.anomalies || []).filter((a: any) => {
      if (!q) return true;
      return `${a.title} ${a.message} ${a.remoteIp || ""} ${a.remotePort || ""} ${a.hostname}`.toLowerCase().includes(q);
    });
  }, [snapshot.anomalies, searchTerm]);

  const onlineAgent = (snapshot.endpoints || []).find((ep: any) => ep.type === "AGENT" && ep.online);
  const statusBadgeText = summary.demoMode
    ? "SIMULATION"
    : connectionMode === "OFFLINE"
    ? "OFFLINE"
    : onlineAgent
    ? `AGENT: ${onlineAgent.hostname}`
    : connectionMode === "SSE"
    ? "SSE LIVE"
    : "POLLING 10S";

  const statusBadgeStyle = summary.demoMode
    ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
    : connectionMode === "OFFLINE"
    ? "bg-rose-500/15 text-rose-400 border-rose-500/30"
    : "bg-emerald-500/10 text-emerald-400 border-emerald-500/25";

  const riskBadgeClass = (risk: string) => {
    if (risk === "CRITICAL") return "bg-rose-500/15 text-rose-400 border border-rose-500/30";
    if (risk === "HIGH") return "bg-amber-500/15 text-amber-400 border border-amber-500/30";
    if (risk === "SUSPICIOUS") return "bg-yellow-500/15 text-yellow-300 border border-yellow-500/30";
    return "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20";
  };

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="p-6 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <Radio size={20} className="text-emerald-400 shrink-0" />
              <h1 className="text-xl font-bold font-mono text-zinc-100">
                Network Telemetry
              </h1>
              <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase flex items-center gap-1.5 ${statusBadgeStyle}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${summary.demoMode ? "bg-amber-400" : connectionMode === "OFFLINE" ? "bg-rose-400" : "bg-emerald-400 animate-pulse"}`} />
                <span>{statusBadgeText}</span>
              </span>
              <span className="px-2 py-0.5 rounded border border-zinc-800 bg-[#141416] text-[10px] font-mono text-zinc-400 uppercase">
                {String(summary.sourceMode || "SPEED_TEST_ONLY").replace(/_/g, " ")}
              </span>
            </div>
            <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">
              Real-time packet inspection and anomaly detection across all endpoints.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedEndpoint}
              onChange={(e) => setSelectedEndpoint(e.target.value)}
              className="px-2.5 py-2 rounded-lg bg-[#141416] border border-zinc-800 text-xs font-mono text-zinc-300 focus:outline-none focus:border-emerald-500"
              aria-label="Filter endpoint"
            >
              <option value="all">All Endpoints ({(snapshot.endpoints || []).length})</option>
              {(snapshot.endpoints || []).map((ep: any) => (
                <option key={ep.endpointId} value={ep.endpointId}>
                  {ep.hostname} {ep.online ? "" : "(offline)"}
                </option>
              ))}
            </select>

            <div className="flex items-center rounded-lg bg-[#141416] border border-zinc-800 p-0.5 text-[10px] font-mono">
              {(["5m", "15m", "1h"] as const).map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => setWindowRange(w)}
                  className={`px-2 py-1.5 rounded-md cursor-pointer transition-colors ${
                    windowRange === w ? "bg-zinc-200 text-zinc-950 font-bold" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {w}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleTogglePause}
              className={`px-3 py-2 rounded-lg border text-xs font-mono font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                paused
                  ? "bg-amber-500/15 border-amber-500/30 text-amber-300"
                  : "bg-[#141416] border-zinc-800 text-zinc-300 hover:bg-[#1a1a1d]"
              }`}
            >
              {paused ? <Play size={12} /> : <Pause size={12} />}
              <span>{paused ? "RESUME" : "PAUSE"}</span>
            </button>

            {isAdmin && (
              <>
                <button
                  type="button"
                  onClick={() => setShowThresholds((p) => !p)}
                  className="px-3 py-2 rounded-lg bg-[#141416] hover:bg-[#1a1a1d] border border-zinc-800 text-zinc-300 text-xs font-mono font-bold flex items-center gap-1.5 cursor-pointer"
                >
                  <SlidersHorizontal size={12} />
                  <span>RULES</span>
                </button>
                <button
                  type="button"
                  onClick={handleToggleDemo}
                  className={`px-3 py-2 rounded-lg border text-xs font-mono font-bold flex items-center gap-1.5 cursor-pointer ${
                    summary.demoMode
                      ? "bg-amber-500/20 border-amber-500/40 text-amber-300"
                      : "bg-[#141416] border-zinc-800 text-zinc-300 hover:bg-[#1a1a1d]"
                  }`}
                >
                  <AlertTriangle size={12} />
                  <span>{summary.demoMode ? "STOP DEMO" : "REPLAY DEMO"}</span>
                </button>
              </>
            )}

            <button
              type="button"
              onClick={() => void loadSnapshot(true)}
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-[#141416] hover:bg-[#1a1a1d] text-zinc-300 font-bold text-xs font-mono transition-colors flex items-center space-x-2 border border-zinc-800 disabled:opacity-50 cursor-pointer uppercase tracking-wide"
            >
              <RefreshCw size={13} className={loading ? "animate-spin" : ""} />
              <span>FORCE REFRESH</span>
            </button>
          </div>
        </div>

        {showThresholds && isAdmin && (
          <div className="pt-3 border-t border-zinc-800 flex flex-wrap items-end gap-3 text-xs font-mono">
            <div>
              <label className="block text-[10px] text-zinc-500 uppercase mb-1">Egress Cap (Mbps)</label>
              <input
                type="number"
                min={5}
                max={10000}
                value={egressCapDraft}
                onChange={(e) => setEgressCapDraft(e.target.value)}
                className="w-28 px-2.5 py-1.5 rounded bg-[#141416] border border-zinc-700 text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-[10px] text-zinc-500 uppercase mb-1">StdDev Multiplier (σ)</label>
              <input
                type="number"
                min={1}
                max={10}
                step={0.5}
                value={stdDevDraft}
                onChange={(e) => setStdDevDraft(e.target.value)}
                className="w-28 px-2.5 py-1.5 rounded bg-[#141416] border border-zinc-700 text-zinc-100"
              />
            </div>
            <button
              type="button"
              onClick={handleSaveThresholds}
              className="px-3.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-bold cursor-pointer"
            >
              SAVE
            </button>
            <div className="text-[10px] text-zinc-500 ml-auto">
              Tor Exit List: {snapshot.torListStatus?.count || 0} IPs ({snapshot.torListStatus?.status || "LOADING"})
            </div>
          </div>
        )}

        {notice && (
          <div className="text-xs font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 rounded-lg px-3 py-2">
            {notice}
          </div>
        )}
      </div>

      {/* 4 Metric KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4.5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex items-center space-x-4">
          <div className="p-2.5 rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20 shrink-0">
            <Activity size={20} />
          </div>
          <div>
            <div className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider">ACTIVE CONNS</div>
            <div className="text-xl font-bold font-mono text-zinc-100 mt-0.5">{summary.activeConns ?? 0}</div>
            <div className="text-[10px] font-mono text-zinc-500">
              {summary.establishedConns ?? 0} ESTAB / {summary.listenConns ?? 0} LISTEN
            </div>
          </div>
        </div>

        <div className="p-4.5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex items-center space-x-4">
          <div className="p-2.5 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 shrink-0">
            <Globe size={20} />
          </div>
          <div>
            <div className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider">CURRENT BANDWIDTH</div>
            <div className="text-xl font-bold font-mono text-zinc-100 mt-0.5">
              {Number(summary.currentMbps ?? 0).toFixed(2)} Mbps
            </div>
            <div className="text-[10px] font-mono text-zinc-500">
              ↓ {Number(summary.ingressMbps ?? 0).toFixed(2)} / ↑ {Number(summary.egressMbps ?? 0).toFixed(2)}
            </div>
          </div>
        </div>

        <div className="p-4.5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex items-center space-x-4">
          <div className="p-2.5 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20 shrink-0">
            <ArrowUpRight size={20} />
          </div>
          <div>
            <div className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider">PEAK BANDWIDTH</div>
            <div className="text-xl font-bold font-mono text-zinc-100 mt-0.5">
              {Number(summary.peakMbps ?? 0).toFixed(2)} Mbps
            </div>
            <div className="text-[10px] font-mono text-zinc-500">
              {summary.peakAt ? new Date(summary.peakAt).toLocaleTimeString([], { hour12: false }) : "Window peak"}
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            setTrafficFilter("ANOMALIES");
            feedRef.current?.scrollIntoView({ behavior: "smooth" });
          }}
          className={`p-4.5 rounded-xl bg-[#0f0f10] border text-left flex items-center space-x-4 cursor-pointer transition-colors ${
            (summary.anomaliesDetected ?? 0) > 0
              ? "border-rose-500/50 hover:bg-rose-500/5"
              : "border-zinc-800/80 hover:border-zinc-700"
          }`}
        >
          <div className={`p-2.5 rounded-lg bg-rose-500/10 text-rose-500 border border-rose-500/20 shrink-0 ${(summary.anomaliesDetected ?? 0) > 0 ? "animate-pulse" : ""}`}>
            <AlertTriangle size={20} />
          </div>
          <div>
            <div className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider">ANOMALIES DETECTED</div>
            <div className={`text-xl font-bold font-mono mt-0.5 ${(summary.anomaliesDetected ?? 0) > 0 ? "text-rose-400" : "text-zinc-100"}`}>
              {summary.anomaliesDetected ?? 0}
            </div>
            <div className="text-[10px] font-mono text-zinc-500">
              Tor list: {snapshot.torListStatus?.count || 0} IPs
            </div>
          </div>
        </button>
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div
          className="lg:col-span-8 p-5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-4 flex flex-col justify-between"
          onMouseEnter={() => setIsHoveringChart(true)}
          onMouseLeave={() => {
            setIsHoveringChart(false);
            if (!pausedRef.current) {
              setFrozenHistory(Array.isArray(snapshot.bandwidthHistory) ? snapshot.bandwidthHistory : []);
            }
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold font-mono text-zinc-100">Live Network Bandwidth</h3>
            <div className="flex items-center gap-4 text-[10px] font-mono">
              <span className="flex items-center gap-1.5 text-emerald-400">
                <span className="w-2 h-0.5 bg-emerald-400" />
                INGRESS
              </span>
              <span className="flex items-center gap-1.5 text-amber-400">
                <span className="w-2 h-0.5 bg-amber-400" />
                EGRESS
              </span>
              <span className="text-zinc-500">CAP: {egressCap} Mbps</span>
              <span className="flex items-center space-x-1.5 text-emerald-400">
                <span className={`w-1.5 h-1.5 rounded-full ${paused ? "bg-amber-400" : "bg-emerald-400 animate-pulse"}`} />
                <span>{paused ? "PAUSED" : "LIVE (MBPS)"}</span>
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            {chartData.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center gap-3 text-xs font-mono text-zinc-500">
                <span>No network telemetry events recorded yet. Run the speed test below to measure live throughput.</span>
                <button
                  type="button"
                  onClick={() => speedTestRef.current?.scrollIntoView({ behavior: "smooth" })}
                  className="px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/30 text-blue-300 text-[11px] font-bold cursor-pointer"
                >
                  Run Speed Test
                </button>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#f59e0b" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1f1f23" vertical={false} />
                  <XAxis dataKey="timeLabel" stroke="#52525b" fontSize={10} tickLine={false} fontFamily="monospace" />
                  <YAxis stroke="#52525b" fontSize={10} tickLine={false} fontFamily="monospace" />
                  <Tooltip content={<BandwidthTooltip />} />
                  {showThresholdLine && (
                    <ReferenceLine
                      y={egressCap}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{ value: `Cap ${egressCap}`, fill: "#fb7185", fontSize: 10, position: "insideTopRight" }}
                    />
                  )}
                  <Area type="monotone" dataKey="rxMbps" stroke="#10b981" strokeWidth={2} fillOpacity={1} fill="url(#rxGrad)" isAnimationActive={false} />
                  <Area type="monotone" dataKey="txMbps" stroke="#f59e0b" strokeWidth={2} fillOpacity={1} fill="url(#txGrad)" isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Protocol Distribution */}
        <div className="lg:col-span-4 p-5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold font-mono text-zinc-100">Protocol Distribution</h3>
            <div className="flex items-center rounded bg-[#141416] border border-zinc-800 p-0.5">
              <button
                type="button"
                onClick={() => setProtoChartMode("bars")}
                className={`p-1 rounded cursor-pointer ${protoChartMode === "bars" ? "bg-zinc-700 text-white" : "text-zinc-500"}`}
                title="Bar view"
              >
                <BarChart3 size={13} />
              </button>
              <button
                type="button"
                onClick={() => setProtoChartMode("donut")}
                className={`p-1 rounded cursor-pointer ${protoChartMode === "donut" ? "bg-zinc-700 text-white" : "text-zinc-500"}`}
                title="Donut view"
              >
                <PieChartIcon size={13} />
              </button>
            </div>
          </div>

          {(snapshot.protocols || []).length === 0 ? (
            <div className="text-xs font-mono text-zinc-500 py-10 text-center">
              No captured protocol telemetry yet.
            </div>
          ) : protoChartMode === "bars" ? (
            <div className="space-y-3 text-xs font-mono flex-1 flex flex-col justify-center">
              {(snapshot.protocols || []).map((item: any, idx: number) => (
                <div key={item.protocol}>
                  <div className="flex justify-between text-zinc-300 text-[11px] mb-1">
                    <span>{item.protocol}</span>
                    <span className="text-zinc-400">{item.count} ({item.percentage}%)</span>
                  </div>
                  <div className="w-full h-1.5 bg-zinc-800 rounded-full overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${item.percentage}%`,
                        backgroundColor: PROTO_COLORS[idx % PROTO_COLORS.length],
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center flex-1 gap-3">
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={snapshot.protocols}
                      dataKey="count"
                      nameKey="protocol"
                      innerRadius={45}
                      outerRadius={68}
                      paddingAngle={2}
                      isAnimationActive={false}
                    >
                      {(snapshot.protocols || []).map((entry: any, idx: number) => (
                        <Cell key={entry.protocol} fill={PROTO_COLORS[idx % PROTO_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{ backgroundColor: "#141416", borderColor: "#27272a", fontSize: "11px", fontFamily: "monospace" }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-wrap justify-center gap-x-3 gap-y-1 text-[10px] font-mono">
                {(snapshot.protocols || []).map((p: any, idx: number) => (
                  <span key={p.protocol} className="flex items-center gap-1 text-zinc-300">
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: PROTO_COLORS[idx % PROTO_COLORS.length] }} />
                    {p.protocol} {p.percentage}%
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Real Network Speed Test Widget */}
      <div ref={speedTestRef}>
        <SpeedTestPanel
          recentTests={snapshot.speedTests || []}
          onTestCompleted={(updatedSnapshot) => {
            if (updatedSnapshot) {
              applySnapshot(updatedSnapshot);
            }
          }}
        />
      </div>

      {/* Live Traffic Feed & Active Anomalies */}
      <div ref={feedRef} className="p-5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-bold font-mono text-zinc-100">
              Live Traffic Feed &amp; Active Anomalies
            </h3>
            {summary.demoMode && (
              <span className="px-2 py-0.5 rounded bg-amber-500/20 border border-amber-500/40 text-amber-300 text-[10px] font-mono font-bold">
                SIMULATION
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search IP, port, proto..."
                className="pl-7 pr-3 py-1.5 rounded-lg bg-[#141416] border border-zinc-800 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-emerald-500 w-48"
              />
            </div>

            <div className="flex flex-wrap items-center rounded-lg bg-[#141416] border border-zinc-800 p-0.5 text-[10px] font-mono">
              {[
                { id: "ALL", label: "All" },
                { id: "FLAGGED", label: "Flagged" },
                { id: "TOR", label: "Tor Exits" },
                { id: "IOC", label: "IOC Matches" },
                { id: "ANOMALIES", label: `Anomalies (${(snapshot.anomalies || []).filter((a: any) => !a.acknowledged).length})` },
              ].map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setTrafficFilter(tab.id as any)}
                  className={`px-2.5 py-1 rounded-md cursor-pointer transition-colors ${
                    trafficFilter === tab.id ? "bg-zinc-200 text-zinc-950 font-bold" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {trafficFilter === "ANOMALIES" ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-zinc-800/80 text-[10px] uppercase text-zinc-500">
                  <th className="pb-3 pr-3 font-medium">TIME / ENDPOINT</th>
                  <th className="pb-3 pr-3 font-medium">ANOMALY</th>
                  <th className="pb-3 pr-3 font-medium">TARGET</th>
                  <th className="pb-3 pr-3 font-medium">SEVERITY</th>
                  <th className="pb-3 font-medium text-right">ACTIONS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/50">
                {filteredAnomalies.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-zinc-500">
                      No network anomalies triggered in this window.
                    </td>
                  </tr>
                ) : (
                  filteredAnomalies.map((a: any) => (
                    <tr key={a.id} className={a.acknowledged ? "opacity-55" : "hover:bg-zinc-900/40"}>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <div className="text-zinc-200">{new Date(a.timestamp).toLocaleTimeString([], { hour12: false })}</div>
                        <div className="text-[10px] text-zinc-500">{a.hostname}</div>
                      </td>
                      <td className="py-3 pr-3">
                        <div className="flex items-center gap-2 text-zinc-100 font-bold">
                          <span>{a.title}</span>
                          {a.isSimulated && (
                            <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 text-[9px] border border-amber-500/30">
                              SIMULATION
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-zinc-400 mt-0.5">{a.message}</div>
                      </td>
                      <td className="py-3 pr-3 text-zinc-300 whitespace-nowrap">
                        {a.remoteIp ? `${a.remoteIp}${a.remotePort ? `:${a.remotePort}` : ""}` : "--"}
                      </td>
                      <td className="py-3 pr-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${riskBadgeClass(a.severity)}`}>
                          {a.severity}
                        </span>
                      </td>
                      <td className="py-3 text-right whitespace-nowrap space-x-1.5">
                        {a.remoteIp && (
                          <>
                            <button
                              type="button"
                              onClick={() => handleCopyIp(a.remoteIp)}
                              className="p-1.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300 cursor-pointer"
                              title="Copy IP"
                            >
                              {copiedIp === a.remoteIp ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
                            </button>
                            {onScanInThreatIntel && (
                              <button
                                type="button"
                                onClick={() => onScanInThreatIntel(a.remoteIp)}
                                className="px-2 py-1 rounded bg-blue-500/15 hover:bg-blue-500/25 text-blue-300 border border-blue-500/30 text-[10px] cursor-pointer"
                              >
                                Scan Intel
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleReportIoc(a.remoteIp, a.title)}
                              disabled={!canMutate}
                              className="px-2 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 text-[10px] cursor-pointer disabled:opacity-45"
                            >
                              Report IOC
                            </button>
                          </>
                        )}
                        {!a.acknowledged ? (
                          <button
                            type="button"
                            onClick={() => handleAckAnomaly(a.id)}
                            disabled={!canMutate}
                            className="px-2 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 text-[10px] cursor-pointer disabled:opacity-45"
                          >
                            Acknowledge
                          </button>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[10px] text-zinc-500">
                            <CheckCircle2 size={11} /> Ack
                          </span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-zinc-800/80 text-[10px] uppercase text-zinc-500">
                  <th className="pb-3 pr-3 font-medium">TIME / ENDPOINT</th>
                  <th className="pb-3 pr-3 font-medium">REMOTE IP:PORT</th>
                  <th className="pb-3 pr-3 font-medium">PROTOCOL</th>
                  <th className="pb-3 pr-3 font-medium">RATE</th>
                  <th className="pb-3 pr-3 font-medium">RISK</th>
                  <th className="pb-3 font-medium text-right">ACTIONS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/50">
                {filteredTraffic.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-xs font-mono text-zinc-500">
                      No matching traffic rows recorded yet. Run the speed test, connect the Python agent, or enable Replay Demo (Admin).
                    </td>
                  </tr>
                ) : (
                  filteredTraffic.slice(0, 40).map((row: any) => (
                    <tr key={row.id} className="hover:bg-zinc-900/40 transition-colors">
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <div className="text-zinc-200">{new Date(row.timestamp).toLocaleTimeString([], { hour12: false })}</div>
                        <div className="text-[10px] text-zinc-500">
                          {row.hostname}
                          {row.processName ? ` • ${row.processName}` : ""}
                        </div>
                      </td>
                      <td className="py-3 pr-3">
                        <div className="text-zinc-200 flex items-center gap-1.5">
                          <span>{row.remoteIp}:{row.remotePort}</span>
                          {row.isTorExit && (
                            <span className="px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[9px]">TOR</span>
                          )}
                          {row.isIocMatch && (
                            <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30 text-[9px]">IOC</span>
                          )}
                          {row.isSimulated && (
                            <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 text-[9px]">SIM</span>
                          )}
                        </div>
                        {row.notes && <div className="text-[10px] text-zinc-500 mt-0.5">{row.notes}</div>}
                      </td>
                      <td className="py-3 pr-3">
                        <span className="px-1.5 py-0.5 rounded bg-zinc-800/80 border border-zinc-700/60 text-zinc-300 text-[10px]">
                          {row.protocol}
                        </span>
                      </td>
                      <td className="py-3 pr-3 text-zinc-400 whitespace-nowrap">
                        {Number(row.bandwidthMbps || 0).toFixed(2)} Mbps
                      </td>
                      <td className="py-3 pr-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${riskBadgeClass(row.risk)}`}>
                          {row.risk}
                        </span>
                      </td>
                      <td className="py-3 text-right whitespace-nowrap space-x-1">
                        <button
                          type="button"
                          onClick={() => handleCopyIp(row.remoteIp)}
                          className="p-1.5 rounded bg-zinc-800/80 hover:bg-zinc-700 text-zinc-300 cursor-pointer"
                          title="Copy IP"
                        >
                          {copiedIp === row.remoteIp ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
                        </button>
                        {onScanInThreatIntel && (
                          <button
                            type="button"
                            onClick={() => onScanInThreatIntel(row.remoteIp)}
                            className="px-2 py-1 rounded bg-blue-500/15 hover:bg-blue-500/25 text-blue-300 border border-blue-500/30 text-[10px] cursor-pointer"
                            title="Scan in Threat Intel"
                          >
                            Intel
                          </button>
                        )}
                        {row.remoteIp && !String(row.remoteIp).includes("local") && !String(row.remoteIp).includes("cloudflare") && canMutate && (
                          <button
                            type="button"
                            onClick={() => handleReportIoc(row.remoteIp, row.notes || row.eventType)}
                            className="p-1.5 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 cursor-pointer"
                            title="Report IOC"
                          >
                            <Flag size={11} />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
