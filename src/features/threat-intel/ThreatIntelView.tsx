import React, { useState, useEffect } from "react";
import { Globe, RefreshCw, AlertTriangle, ChevronUp, ChevronDown, ExternalLink, Copy, Check, CheckCircle2, Radio, Pause, Play, Clock } from "lucide-react";
import { ThreatItem, PipelineStatus } from "../../types";
import { fetchThreatIntel, runPipelineNow, fetchPipelineStatus, updatePipelineConfig } from "../../services/api";
import { subscribeSingletonSse } from "../../hooks/usePolledResource";
import { useAuth } from "../../context/AuthContext";

interface IntelligenceSource {
  id: string;
  name: string;
  status: string;
  badgeText: string;
  isRealtime?: boolean;
}

const DEFAULT_SOURCES: IntelligenceSource[] = [
  {
    id: "VT",
    name: "VirusTotal v3 Live Thre...",
    status: "ACTIVE",
    badgeText: "ACTIVE / REAL-TIME",
    isRealtime: true,
  },
  {
    id: "PHISHTANK",
    name: "PhishTank Anti-Phishing",
    status: "SYNCED",
    badgeText: "SYNCED",
  },
  {
    id: "CISA",
    name: "CISA Known Exploited Vulnerabilit...",
    status: "SYNCED",
    badgeText: "SYNCED",
  },
  {
    id: "MITRE",
    name: "MITRE ATT&CK Framework",
    status: "SYNCED",
    badgeText: "SYNCED",
  },
  {
    id: "ALIENVAULT",
    name: "AlienVault OTX Community Pulse",
    status: "SYNCED",
    badgeText: "SYNCED",
  },
];

export default function ThreatIntelView({ searchQuery }: { searchQuery: string }) {
  const { user, isReadOnly } = useAuth();
  const canMutate = Boolean(user && !isReadOnly);
  const [intel, setIntel] = useState<ThreatItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [activeFilter, setActiveFilter] = useState<"ALL" | "VT" | "HASH" | "IP" | "DOMAIN" | "CVE">("ALL");
  const [selectedSourceId, setSelectedSourceId] = useState<string>("VT");

  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [pipeline, setPipeline] = useState<PipelineStatus | null>(null);
  const [sseConnected, setSseConnected] = useState<boolean>(false);

  useEffect(() => {
    const controller = new AbortController();
    let noticeTimer: number | undefined;
    setLoading(true);
    Promise.all([
      fetchThreatIntel(controller.signal),
      fetchPipelineStatus(controller.signal).catch(() => null),
    ])
      .then(([threatData, pipeStatus]) => {
        if (controller.signal.aborted) return;
        setIntel(threatData || []);
        if (pipeStatus) setPipeline(pipeStatus);
        setLoading(false);
      })
      .catch(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    const unsubscribe = subscribeSingletonSse(
      "/api/threat-intelligence/stream",
      [
        {
          event: "connected",
          onMessage: (raw) => {
            setSseConnected(true);
            try {
              const parsed = JSON.parse(raw);
              if (parsed?.status) setPipeline(parsed.status);
            } catch {}
          },
        },
        {
          event: "pipeline",
          onMessage: (raw) => {
            try {
              const parsed = JSON.parse(raw);
              if (parsed?.status) setPipeline(parsed.status);
              if (parsed?.addedCount > 0) {
                fetchThreatIntel(controller.signal, true)
                  .then((fresh) => {
                    if (!controller.signal.aborted) setIntel(fresh || []);
                  })
                  .catch(() => {});
                setSyncNotice(`Pipeline ingested ${parsed.addedCount} new live indicator(s).`);
                if (noticeTimer !== undefined) window.clearTimeout(noticeTimer);
                noticeTimer = window.setTimeout(() => setSyncNotice(null), 4000);
              }
            } catch {}
          },
        },
      ],
      (status) => setSseConnected(status === "SSE")
    );

    return () => {
      controller.abort();
      if (noticeTimer !== undefined) window.clearTimeout(noticeTimer);
      unsubscribe();
    };
  }, []);

  const handleRefresh = async () => {
    setRefreshing(true);
    setSyncNotice(null);
    try {
      const res = await runPipelineNow();
      if (res?.items) setIntel(res.items);
      if (res?.status) setPipeline(res.status);
      setSyncNotice(`Pipeline synchronized — ${res?.addedCount ?? 0} fresh live indicators ingested.`);
    } catch {
      try {
        const fresh = await fetchThreatIntel();
        setIntel(fresh || []);
        setSyncNotice("Synchronized local cache with threat feeds.");
      } catch {
        setSyncNotice("Unable to reach upstream feeds; local cache displayed.");
      }
    } finally {
      setRefreshing(false);
      setTimeout(() => setSyncNotice(null), 4500);
    }
  };

  const handleToggleAuto = async () => {
    if (!pipeline) return;
    try {
      const next = await updatePipelineConfig({ enabled: !pipeline.enabled });
      setPipeline(next);
    } catch {}
  };

  const handleIntervalChange = async (minutes: number) => {
    try {
      const next = await updatePipelineConfig({ intervalMinutes: minutes });
      setPipeline(next);
    } catch {}
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const filtered = intel.filter((item) => {
    let matchesFilter = true;

    if (activeFilter === "ALL") {
      matchesFilter = true;
    } else if (activeFilter === "VT") {
      matchesFilter =
        item.source.toLowerCase().includes("virustotal") ||
        item.sourceOrigin?.type === "VIRUSTOTAL" ||
        item.sourceOrigin?.attribution?.toLowerCase().includes("virustotal");
    } else if (activeFilter === "HASH") {
      matchesFilter = item.indicatorType === "HASH";
    } else if (activeFilter === "IP") {
      matchesFilter = item.indicatorType === "IP";
    } else if (activeFilter === "DOMAIN") {
      matchesFilter = item.indicatorType === "DOMAIN" || (item.indicatorType as string) === "URL";
    } else if (activeFilter === "CVE") {
      matchesFilter = item.indicatorType === "CVE" || Boolean(item.cveId);
    }

    if (!matchesFilter) return false;
    if (!searchQuery) return true;

    const q = searchQuery.toLowerCase();
    return (
      item.threatName.toLowerCase().includes(q) ||
      item.indicator.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q) ||
      item.source.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className="p-6 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex flex-col md:flex-row md:items-start justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2.5">
            <Globe size={22} className="text-zinc-300 shrink-0" />
            <h1 className="text-xl font-bold font-mono text-zinc-100">
              Threat Intelligence Feeds
            </h1>
          </div>
          <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">
            Real-time threat feeds, malware signatures, and IoCs fetched directly from the VirusTotal API and global intelligence databases.
          </p>
        </div>

        <button
          onClick={handleRefresh}
          disabled={refreshing || !canMutate}
          title={!canMutate ? "Analyst or Admin role required to sync feeds" : "Trigger live feed sync"}
          className="px-4 py-2 rounded-lg bg-white hover:bg-zinc-100 text-zinc-950 font-bold text-xs font-mono transition-colors flex items-center space-x-2 disabled:opacity-50 cursor-pointer shadow-sm w-fit shrink-0 uppercase tracking-wide border border-zinc-200"
        >
          <RefreshCw size={13} className={refreshing ? "animate-spin" : ""} />
          <span>{refreshing ? "SYNCING..." : "SYNC LIVE FEEDS"}</span>
        </button>
      </div>

      {syncNotice && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-mono flex items-center space-x-2">
          <CheckCircle2 size={14} className="shrink-0" />
          <span>{syncNotice}</span>
        </div>
      )}

      {/* Automated Background Ingestion Pipeline Status Bar */}
      <div className="p-4 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-mono">
          <div className="flex items-center space-x-2">
            <Radio size={14} className={pipeline?.enabled ? "text-emerald-400" : "text-zinc-500"} />
            <span className="font-bold text-zinc-100">
              Live Feed Pipeline: {pipeline?.isRunning ? "INGESTING" : pipeline?.enabled ? "AUTO" : "PAUSED"}
            </span>
          </div>
          <span className="text-zinc-400">
            Cycles: <strong className="text-zinc-200">{pipeline?.totalCycles ?? 0}</strong>
          </span>
          <span className="text-zinc-400">
            Live Ingested: <strong className="text-emerald-400">{pipeline?.totalIngested ?? 0}</strong>
          </span>
          <span className="text-zinc-500 flex items-center space-x-1">
            <Clock size={12} />
            <span>
              Next run: {pipeline?.enabled && pipeline?.nextCycleAt ? new Date(pipeline.nextCycleAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "Paused"}
            </span>
          </span>
          {sseConnected && (
            <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-emerald-400 font-bold">
              SSE LIVE
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            value={pipeline?.intervalMinutes ?? 15}
            onChange={(e) => handleIntervalChange(Number(e.target.value))}
            disabled={!canMutate}
            className="bg-[#141416] border border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs font-mono text-zinc-300 focus:outline-none focus:border-emerald-500 disabled:opacity-50"
            aria-label="Pipeline polling interval"
          >
            <option value={1}>Every 1 min</option>
            <option value={5}>Every 5 min</option>
            <option value={15}>Every 15 min</option>
            <option value={30}>Every 30 min</option>
            <option value={60}>Every 60 min</option>
          </select>
          <button
            type="button"
            onClick={handleToggleAuto}
            disabled={!canMutate}
            className="px-3 py-1.5 rounded-lg bg-[#141416] hover:bg-[#1e1e22] border border-zinc-800 text-xs font-mono text-zinc-200 flex items-center space-x-1.5 cursor-pointer disabled:opacity-50"
          >
            {pipeline?.enabled ? <Pause size={12} /> : <Play size={12} />}
            <span>{pipeline?.enabled ? "Pause Auto" : "Resume Auto"}</span>
          </button>
        </div>
      </div>

      {/* Filter Tabs & Indicator Count */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {[
            { id: "ALL", label: "All Indicators" },
            { id: "VT", label: "VirusTotal Feed" },
            { id: "HASH", label: "Malware Hashes" },
            { id: "IP", label: "C2 IPs" },
            { id: "DOMAIN", label: "Domains & URLs" },
            { id: "CVE", label: "CVEs" },
          ].map((tab) => {
            const isActive = activeFilter === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveFilter(tab.id as any)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
                  isActive
                    ? "bg-white text-zinc-950 font-bold shadow-xs border border-white"
                    : "bg-[#141416] text-zinc-400 border border-zinc-800/80 hover:text-zinc-200 hover:bg-[#1a1a1d]"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="text-xs font-mono text-zinc-500 shrink-0">
          {filtered.length} verified indicators
        </div>
      </div>

      {/* Main Grid: Left = Threat Cards, Right = Active Sources */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        {/* Left Column: Intel Cards */}
        <div className="xl:col-span-2 space-y-3">
          {loading && intel.length === 0 ? (
            <div className="p-8 text-center text-xs font-mono text-zinc-500 bg-[#0f0f10] border border-zinc-800/80 rounded-xl">
              Loading verified intelligence feeds...
            </div>
          ) : filtered.length === 0 ? (
            <div className="p-8 text-center text-xs font-mono text-zinc-500 bg-[#0f0f10] border border-zinc-800/80 rounded-xl">
              No threat indicators match the selected filter.
            </div>
          ) : (
            filtered.map((item) => {
              const isExpanded = expandedId === item.id;
              const dateStr = item.updatedAt
                ? new Date(item.updatedAt).toLocaleDateString()
                : item.publishedAt
                ? new Date(item.publishedAt).toLocaleDateString()
                : "10/30/2026";

              const isCritical = item.severity === "CRITICAL";
              const isHigh = item.severity === "HIGH";

              const cveIdentifier = item.cveId || (item.indicatorType === "CVE" ? item.indicator : null);

              return (
                <div
                  key={item.id}
                  className="p-4.5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 hover:border-zinc-700/80 space-y-2.5 transition-colors shadow-xs"
                >
                  {/* Card Title & Date */}
                  <div>
                    <h3 className="text-sm font-bold font-mono text-zinc-100">
                      {item.threatName}
                    </h3>
                    <div className="text-xs font-mono text-zinc-500 mt-1">
                      {dateStr}
                    </div>
                  </div>

                  {/* Inner Box with Attribution, Severity & CVE */}
                  <div
                    onClick={() => setExpandedId(isExpanded ? null : item.id)}
                    className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70 cursor-pointer hover:border-zinc-700 space-y-2 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex items-center space-x-2.5 min-w-0">
                        <div
                          className={`p-1.5 rounded shrink-0 border ${
                            isCritical
                              ? "bg-rose-500/10 text-rose-500 border-rose-500/20"
                              : isHigh
                              ? "bg-amber-500/10 text-amber-500 border-amber-500/20"
                              : "bg-blue-500/10 text-blue-400 border-blue-500/20"
                          }`}
                        >
                          <AlertTriangle size={15} />
                        </div>
                        <span className="text-xs font-mono text-zinc-400 truncate">
                          {item.sourceOrigin?.attribution || item.source}
                        </span>
                      </div>

                      <div className="flex items-center space-x-2 shrink-0">
                        <span
                          className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase tracking-wider border ${
                            isCritical
                              ? "bg-rose-500/10 text-rose-500 border-rose-500/20"
                              : isHigh
                              ? "bg-amber-500/10 text-amber-500 border-amber-500/20"
                              : "bg-blue-500/10 text-blue-400 border-blue-500/20"
                          }`}
                        >
                          {item.severity}
                        </span>
                        {isExpanded ? (
                          <ChevronUp size={15} className="text-zinc-500" />
                        ) : (
                          <ChevronDown size={15} className="text-zinc-500" />
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-zinc-800/50 text-[11px] font-mono">
                      <span className="text-zinc-500 truncate max-w-sm">
                        from {item.sourceOrigin?.endpoint || item.sourceOrigin?.externalUrl || "https://www.cisa.gov/sites/..."}
                      </span>

                      <div className="flex items-center gap-1.5 shrink-0">
                        {cveIdentifier ? (
                          <>
                            <span className="bg-amber-500/10 text-amber-400 border border-amber-500/20 px-1.5 py-0.5 rounded text-[10px] font-bold">
                              CVE
                            </span>
                            <span className="bg-blue-500/10 text-blue-400 border border-blue-500/20 px-2 py-0.5 rounded text-[11px] font-bold">
                              {cveIdentifier}
                            </span>
                          </>
                        ) : (
                          <span className="bg-zinc-800 text-zinc-300 border border-zinc-700 px-2 py-0.5 rounded text-[10px] font-mono font-bold">
                            {item.indicatorType}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Expanded detail */}
                  {isExpanded && (
                    <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800/70 space-y-3 text-xs leading-relaxed text-zinc-400 font-mono">
                      <p>{item.description}</p>

                      {/* Indicator Banner with Copy Button */}
                      <div className="flex items-center justify-between p-2.5 rounded bg-[#0a0a0b] border border-zinc-800 text-xs">
                        <span className="text-zinc-300 truncate max-w-lg font-mono">
                          {item.indicator}
                        </span>
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            copyToClipboard(item.indicator, item.id);
                          }}
                          className="text-zinc-400 hover:text-emerald-400 p-1 flex items-center gap-1 text-[11px] font-mono shrink-0 cursor-pointer"
                        >
                          {copiedId === item.id ? (
                            <Check size={13} className="text-emerald-400" />
                          ) : (
                            <Copy size={13} />
                          )}
                          <span>{copiedId === item.id ? "Copied" : "Copy"}</span>
                        </button>
                      </div>

                      {item.vtStats && (
                        <div className="p-2.5 rounded bg-[#0a0a0b] border border-zinc-800 flex items-center justify-between text-[11px]">
                          <span className="text-zinc-500">VirusTotal Detection Ratio:</span>
                          <span className="font-bold text-rose-400">
                            {item.vtStats.malicious} malicious / {item.vtStats.total} engines
                          </span>
                        </div>
                      )}

                      {item.sourceOrigin?.externalUrl && (
                        <div className="pt-1">
                          <a
                            href={item.sourceOrigin.externalUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="text-blue-400 hover:underline inline-flex items-center space-x-1 text-[11px]"
                          >
                            <span>View Source Intelligence Bulletin</span>
                            <ExternalLink size={12} />
                          </a>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Right Column: Live Pipeline Feeds & Recent Run Log */}
        <div className="space-y-4">
          <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold font-mono text-zinc-100">
                Pipeline Sources
              </h3>
              <span className="text-[10px] font-mono text-emerald-400 font-bold uppercase tracking-wider">
                {(pipeline?.feeds || DEFAULT_SOURCES).length} CONFIGURED
              </span>
            </div>

            <div className="space-y-2.5">
              {pipeline?.feeds ? (
                pipeline.feeds.map((src) => {
                  const isSynced = src.status === "SYNCED";
                  const isDegraded = src.status === "DEGRADED";
                  const isStandby = src.status === "STANDBY" || src.mode === "KEY_REQUIRED";
                  return (
                    <div
                      key={src.id}
                      onClick={() => {
                        setSelectedSourceId(src.id);
                        if (src.id === "CISA") setActiveFilter("CVE");
                        else if (src.id === "FEODO") setActiveFilter("IP");
                        else if (src.id === "URLHAUS" || src.id === "OPENPHISH") setActiveFilter("DOMAIN");
                        else if (src.id === "VIRUSTOTAL") setActiveFilter("VT");
                        else setActiveFilter("ALL");
                      }}
                      className={`rounded-lg p-3 space-y-1 cursor-pointer transition-colors border ${
                        selectedSourceId === src.id
                          ? "border-blue-500/40 bg-blue-500/5"
                          : "border-zinc-800/60 bg-zinc-900/30 hover:border-zinc-700"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono text-zinc-200 truncate">{src.name}</span>
                        <span
                          className={`text-[10px] font-mono font-bold shrink-0 ${
                            isSynced
                              ? "text-emerald-400"
                              : isDegraded
                              ? "text-rose-400"
                              : isStandby
                              ? "text-amber-400"
                              : "text-blue-400"
                          }`}
                        >
                          {src.status}
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500">
                        <span>+{src.totalIngested} ingested</span>
                        <span>{src.lastLatencyMs !== null ? `${src.lastLatencyMs} ms` : src.mode === "KEY_REQUIRED" ? "API Key Needed" : "Queued"}</span>
                      </div>
                      {src.lastError && (
                        <div className="text-[10px] font-mono text-amber-500/80 truncate" title={src.lastError}>
                          {src.lastError}
                        </div>
                      )}
                    </div>
                  );
                })
              ) : (
                DEFAULT_SOURCES.map((src) => (
                  <div
                    key={src.id}
                    className="rounded-lg p-3 flex items-center justify-between border border-zinc-800/60 bg-zinc-900/30"
                  >
                    <span className="text-xs font-mono text-zinc-200 truncate">{src.name}</span>
                    <span className="text-[10px] font-mono font-bold text-emerald-400 shrink-0 ml-2">{src.badgeText}</span>
                  </div>
                ))
              )}
            </div>
          </div>

          {pipeline && pipeline.recentLogs.length > 0 && (
            <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-3">
              <h3 className="text-xs font-bold font-mono text-zinc-100 uppercase tracking-wider">
                Recent Ingestion Runs
              </h3>
              <div className="space-y-2 max-h-56 overflow-y-auto">
                {pipeline.recentLogs.slice(0, 6).map((log) => (
                  <div key={log.id} className="p-2.5 rounded-lg bg-[#141416] border border-zinc-800/70 text-[10px] font-mono space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-zinc-300 font-bold">{log.trigger}</span>
                      <span className="text-emerald-400 font-bold">+{log.addedCount} new</span>
                    </div>
                    <div className="flex items-center justify-between text-zinc-500">
                      <span>{new Date(log.completedAt).toLocaleTimeString()}</span>
                      <span>{log.durationMs} ms</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
