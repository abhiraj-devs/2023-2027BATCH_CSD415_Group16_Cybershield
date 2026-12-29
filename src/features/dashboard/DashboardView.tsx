import React, { useState } from "react";
import { 
  ShieldAlert, 
  TrendingUp, 
  Activity,
  ArrowUpRight,
  Download,
  FileText,
  Zap,
  Trash2,
  Bug,
  MailWarning
} from "lucide-react";
import {
  fetchPhishingHistory,
  fetchMalwareHistory,
  fetchEmailHistory,
  deletePhishingScan,
  deleteMalwareScan,
  deleteEmailScan,
  clearAllHistory,
  notifyScansUpdated,
} from "../../services/api";
import { useAuth } from "../../context/AuthContext";
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  Tooltip, 
  PieChart, 
  Pie, 
  Cell, 
  CartesianGrid 
} from "recharts";
import { DashboardSummary, SecurityAlert, NetworkEvent, ThreatItem, PhishingScan, MalwareScan, EmailAnalysisResult } from "../../types";

interface DashboardViewProps {
  summary: DashboardSummary | null;
  alerts: SecurityAlert[];
  networkEvents: NetworkEvent[];
  threatIntel?: ThreatItem[];
  phishingScans?: PhishingScan[];
  malwareScans?: MalwareScan[];
  emailScans?: EmailAnalysisResult[];
  onNavigate: (tab: string) => void;
  onOpenQuickScan?: () => void;
}

const CustomTooltip = ({ active, payload, label }: any) => {
  if (active && payload && payload.length) {
    return (
      <div className="bg-[#111111] border border-[#333] p-3 rounded-md shadow-lg">
        <p className="text-xs font-mono text-zinc-300 mb-1">{label}</p>
        {payload.map((p: any, i: number) => (
          <p key={i} className="text-xs font-mono" style={{ color: p.color }}>
            {p.name}: <span className="font-bold text-white">{p.value}</span>
          </p>
        ))}
      </div>
    );
  }
  return null;
};

export default function DashboardView({
  summary,
  alerts,
  networkEvents,
  threatIntel = [],
  phishingScans = [],
  malwareScans = [],
  emailScans = [],
  onNavigate,
  onOpenQuickScan,
}: DashboardViewProps) {
  const { user, isReadOnly } = useAuth();
  const [pdfExporting, setPdfExporting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [clearingAll, setClearingAll] = useState(false);

  const recentScans = [
    ...phishingScans.map((s) => ({
      id: s.id,
      kind: "phishing" as const,
      label: s.url,
      verdict: s.classification,
      score: `${s.riskScore}/100`,
      timestamp: s.scannedAt,
      isThreat: s.classification === "PHISHING" || s.classification === "SUSPICIOUS",
      tab: "phishing",
    })),
    ...malwareScans.map((m) => ({
      id: m.id,
      kind: "malware" as const,
      label: m.filename,
      verdict: m.malicious ? "MALICIOUS" : "SAFE",
      score: `${m.detectionCount}/${m.totalEngines || 72}`,
      timestamp: m.scannedAt,
      isThreat: m.malicious,
      tab: "malware",
    })),
    ...emailScans.map((e) => ({
      id: e.id,
      kind: "email" as const,
      label: e.headers?.subject || e.filename,
      verdict: e.verdict,
      score: `${e.riskScore}/100`,
      timestamp: e.analyzedAt,
      isThreat: e.verdict === "PHISHING" || e.verdict === "SUSPICIOUS",
      tab: "emailPhishing",
    })),
  ].sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));

  const handleDeleteScan = async (kind: "phishing" | "malware" | "email", id: string) => {
    if (!user?.email) return;
    setDeletingId(id);
    try {
      if (kind === "phishing") await deletePhishingScan(id, user.email);
      else if (kind === "malware") await deleteMalwareScan(id, user.email);
      else await deleteEmailScan(id, user.email);
      notifyScansUpdated();
    } catch (e) {
      console.error("Delete scan failed:", e);
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearAllScans = async () => {
    if (!user?.email || recentScans.length === 0) return;
    if (!confirm("Delete all of your saved scan history?")) return;
    setClearingAll(true);
    try {
      await clearAllHistory(user.email);
      notifyScansUpdated();
    } catch (e) {
      console.error("Clear scan history failed:", e);
    } finally {
      setClearingAll(false);
    }
  };

  const handleInstantPdf = async () => {
    setPdfExporting(true);
    try {
      const [{ downloadSecurityOverviewPDF }, ph, mw, em] = await Promise.all([
        import("../../utils/pdfExport"),
        fetchPhishingHistory(user?.email || undefined).catch(() => []),
        fetchMalwareHistory(user?.email || undefined).catch(() => []),
        fetchEmailHistory(user?.email || undefined).catch(() => []),
      ]);
      await downloadSecurityOverviewPDF({
        summary,
        alerts,
        networkEvents,
        threatIntel,
        phishingScans: ph,
        malwareScans: mw,
        emailScans: em,
        generatedBy: user?.displayName || user?.email || "SOC Lead Analyst",
        reportTemplate: "COMPLIANCE",
      });
    } finally {
      setPdfExporting(false);
    }
  };

  const handleDownloadReport = () => {
    let csv = "Type,ID,Timestamp,Severity/Status,Detail\n";

    alerts.forEach((a) => {
      csv += `Alert,${a.id},${a.createdAt || a.timestamp},${a.severity},"${a.title}: ${a.message.replace(/"/g, '""')}"\n`;
    });

    networkEvents.forEach((e) => {
      csv += `Network,${e.id},${e.timestamp},${e.severity},"${e.eventType} (${e.sourceIp} -> ${e.destinationIp})"\n`;
    });

    const blob = new Blob([csv], { type: "text/csv" });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.setAttribute("hidden", "");
    a.setAttribute("href", url);
    a.setAttribute("download", `CyberShield_Report_${new Date().toISOString().split("T")[0]}.csv`);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  // Build severity distribution from real active alerts & threat intel
  const severitySource = alerts.length > 0 ? alerts : threatIntel;
  const criticalCount = severitySource.filter((i: any) => i.severity === "CRITICAL").length;
  const highCount = severitySource.filter((i: any) => i.severity === "HIGH").length;
  const mediumCount = severitySource.filter((i: any) => i.severity === "MEDIUM").length;
  const lowCount = severitySource.filter((i: any) => i.severity === "LOW" || i.severity === "INFO").length;

  const severityDistribution = [
    { name: "Critical", value: criticalCount, color: "#ef4444" },
    { name: "High", value: highCount, color: "#f97316" },
    { name: "Medium", value: mediumCount, color: "#eab308" },
    { name: "Low/Info", value: lowCount, color: "#3b82f6" },
  ];
  const hasSeverityData = criticalCount + highCount + mediumCount + lowCount > 0;

  // Build rolling 24-hour bucket chart from real timestamps
  const now = Date.now();
  const buckets = Array.from({ length: 6 }, (_, i) => {
    const start = now - (6 - i) * 4 * 60 * 60 * 1000;
    const end = now - (5 - i) * 4 * 60 * 60 * 1000;
    const label = new Date(end).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
    const countInRange = (items: Array<{ createdAt?: string; timestamp?: string; publishedAt?: string; scannedAt?: string; analyzedAt?: string }>, key: "createdAt" | "timestamp" | "publishedAt" | "scannedAt" | "analyzedAt") =>
      items.filter((item) => {
        const raw = item[key];
        if (!raw) return false;
        const ts = Date.parse(raw);
        return Number.isFinite(ts) && ts >= start && ts < end;
      }).length;
    return {
      time: label,
      scans:
        countInRange(phishingScans, "scannedAt") +
        countInRange(malwareScans, "scannedAt") +
        countInRange(emailScans, "analyzedAt") +
        countInRange(networkEvents, "timestamp"),
      threats:
        countInRange(phishingScans.filter((s) => s.classification !== "SAFE"), "scannedAt") +
        countInRange(malwareScans.filter((m) => m.malicious), "scannedAt") +
        countInRange(emailScans.filter((e) => e.verdict !== "SAFE"), "analyzedAt") +
        countInRange(alerts, "createdAt"),
    };
  });
  const hasActivityData = buckets.some((b) => b.scans > 0 || b.threats > 0);

  return (
    <div className="space-y-6">
      {/* Top Banner / Welcome Card */}
      <div className="flex flex-col md:flex-row md:items-start justify-between gap-4 sm:gap-6 p-4 sm:p-6 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f]">
        <div className="space-y-1.5 sm:space-y-2 max-w-2xl min-w-0">
          <h1 className="text-lg sm:text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
            System Overview
          </h1>
          <p className="text-zinc-600 dark:text-zinc-400 text-xs sm:text-sm leading-relaxed">
            Real-time multi-vector telemetry, Random Forest URL classification, virus hash analysis, and integrated threat intelligence feeds.
          </p>
        </div>

        <div className="flex flex-wrap gap-2 shrink-0 w-full sm:w-auto pt-2 sm:pt-0">
          {onOpenQuickScan && !isReadOnly && (
            <button
              onClick={onOpenQuickScan}
              className="flex-1 sm:flex-initial px-4 py-2 rounded-lg bg-[#059669] hover:bg-[#10b981] text-white font-bold text-xs transition-colors flex items-center justify-center space-x-1.5 cursor-pointer shadow-xs"
              title="Instant Unified Threat Scan (⌘K)"
            >
              <Zap size={14} />
              <span>Quick Scan</span>
            </button>
          )}
          {!isReadOnly && (
            <button
              onClick={() => onNavigate("phishing")}
              className="flex-1 sm:flex-initial px-4 py-2 rounded-lg text-zinc-950 bg-white hover:bg-zinc-100 font-bold text-xs transition-colors flex items-center justify-center space-x-1.5 cursor-pointer"
            >
              <span>Scan URL</span>
              <ArrowUpRight size={14} />
            </button>
          )}
          <button
            onClick={handleInstantPdf}
            disabled={pdfExporting}
            className="flex-1 sm:flex-initial px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold text-xs transition-colors flex items-center justify-center space-x-1.5 cursor-pointer disabled:opacity-50"
            title="One-click SHA-256 sealed compliance PDF"
          >
            <FileText size={14} />
            <span>{pdfExporting ? "Exporting..." : "Audit PDF"}</span>
          </button>
          <button
            onClick={handleDownloadReport}
            className="w-full sm:w-auto px-4 py-2 rounded-lg bg-zinc-100 dark:bg-[#141414] border border-zinc-300 dark:border-[#262626] hover:bg-zinc-200 dark:hover:bg-[#1f1f1f] text-zinc-700 dark:text-zinc-300 font-semibold text-xs transition-colors flex items-center justify-center space-x-1.5 cursor-pointer"
          >
            <Download size={14} />
            <span>CSV</span>
          </button>
        </div>
      </div>

      {/* Row 1: Primary Summary Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Card 1: Total Scans */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-2">
          <div className="flex items-center justify-between text-zinc-500">
            <span className="text-xs font-mono uppercase tracking-wider">TOTAL SCANS</span>
            <Activity size={16} />
          </div>
          <div className="flex items-baseline space-x-2">
            <span className="text-3xl font-bold text-zinc-900 dark:text-zinc-100 font-mono">
              {user?.email ? (summary?.totalScans ?? recentScans.length) : 0}
            </span>
            <span className="text-xs font-mono text-zinc-500">RECORDED</span>
          </div>
        </div>

        {/* Card 2: Phishing Threats */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-2">
          <div className="flex items-center justify-between text-zinc-500">
            <span className="text-xs font-mono uppercase tracking-wider">PHISHING THREATS</span>
            <ShieldAlert size={16} />
          </div>
          <div className="flex items-baseline space-x-2">
            <span className="text-3xl font-bold text-red-500 font-mono">
              {user?.email ? (summary?.phishingThreats ?? 0) : 0}
            </span>
            <span className="text-xs font-mono text-zinc-500">DETECTED</span>
          </div>
        </div>

        {/* Card 3: Malware Threats */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-2">
          <div className="flex items-center justify-between text-zinc-500">
            <span className="text-xs font-mono uppercase tracking-wider">MALWARE THREATS</span>
            <Bug size={16} />
          </div>
          <div className="flex items-baseline space-x-2">
            <span className="text-3xl font-bold text-amber-500 font-mono">
              {user?.email ? (summary?.malwareThreats ?? 0) : 0}
            </span>
            <span className="text-xs font-mono text-zinc-500">FLAGGED</span>
          </div>
        </div>

        {/* Card 4: Email Threats */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-2">
          <div className="flex items-center justify-between text-zinc-500">
            <span className="text-xs font-mono uppercase tracking-wider">EMAIL THREATS</span>
            <MailWarning size={16} />
          </div>
          <div className="flex items-baseline space-x-2">
            <span className="text-3xl font-bold text-orange-500 font-mono">
              {user?.email ? (summary?.emailThreats ?? 0) : 0}
            </span>
            <span className="text-xs font-mono text-zinc-500">FLAGGED</span>
          </div>
        </div>
      </div>

      {/* Row 2: Live Threat Intel & Active Critical Alerts */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] flex items-center justify-between">
          <div className="space-y-1">
            <div className="text-[11px] font-mono text-zinc-500 uppercase tracking-wider">
              LIVE THREAT INDICATORS
            </div>
            <div className="flex items-baseline space-x-2">
              <span className="text-3xl font-bold text-zinc-900 dark:text-zinc-100 font-mono">
                {summary?.threatIntelItems ?? threatIntel.length}
              </span>
              <span className="text-xs text-zinc-500 font-mono">ingested IOCs</span>
            </div>
          </div>
          <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-500">
            <Activity size={18} />
          </div>
        </div>

        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] flex items-center justify-between">
          <div className="space-y-1">
            <div className="text-[11px] font-mono text-zinc-500 uppercase tracking-wider">
              OPEN CRITICAL / HIGH ALERTS
            </div>
            <div className="flex items-baseline space-x-2">
              <span className="text-3xl font-bold text-zinc-900 dark:text-zinc-100 font-mono">
                {summary?.criticalAlerts ?? alerts.filter((a) => !a.acknowledged && (a.severity === "CRITICAL" || a.severity === "HIGH")).length}
              </span>
              <span className="text-xs text-zinc-500 font-mono">unacknowledged</span>
            </div>
          </div>
          <div className="w-10 h-10 rounded-lg bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400">
            <TrendingUp size={18} />
          </div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Activity Over Time */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Telemetry Volume</h3>
            <div className="px-2 py-0.5 rounded text-[10px] font-mono text-zinc-500 border border-zinc-200 dark:border-[#262626]">
              24-HR ROLLING
            </div>
          </div>

          <div className="h-64 w-full">
            {hasActivityData ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={buckets}>
                  <CartesianGrid strokeDasharray="2 2" stroke="#222" vertical={false} />
                  <XAxis dataKey="time" stroke="#555" textAnchor="end" tick={{fontSize: 10, fontFamily: 'monospace'}} axisLine={false} tickLine={false} />
                  <YAxis stroke="#555" tick={{fontSize: 10, fontFamily: 'monospace'}} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip content={<CustomTooltip />} />
                  <Area type="monotone" dataKey="scans" stroke="#3b82f6" strokeWidth={2} fillOpacity={0.1} fill="#3b82f6" name="Events" />
                  <Area type="monotone" dataKey="threats" stroke="#ef4444" strokeWidth={2} fillOpacity={0.1} fill="#ef4444" name="Alerts" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs font-mono text-zinc-500">
                No telemetry events recorded in the last 24 hours.
              </div>
            )}
          </div>
        </div>

        {/* Threat Severity Distribution */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] flex flex-col justify-between">
          <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 mb-4">
            {alerts.length > 0 ? "Alert Severity" : "Intel Severity"}
          </h3>
          
          <div className="flex-1 min-h-[170px] flex items-center justify-center">
            {hasSeverityData ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityDistribution.filter((d) => d.value > 0)}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={75}
                    paddingAngle={3}
                    dataKey="value"
                    stroke="none"
                  >
                    {severityDistribution.filter((d) => d.value > 0).map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<CustomTooltip />} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="text-xs font-mono text-zinc-500 text-center">
                No severity data yet.
              </div>
            )}
          </div>

          <div className="space-y-2 mt-4 pt-3 border-t border-zinc-100 dark:border-[#1c1c1c]">
            {severityDistribution.map((item, idx) => (
              <div key={idx} className="flex items-center justify-between text-xs font-mono">
                <div className="flex items-center space-x-2">
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
                  <span className="text-zinc-600 dark:text-zinc-400">{item.name}</span>
                </div>
                <span className="text-zinc-800 dark:text-zinc-200 font-bold">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Grid: Events & Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Alerts */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-4">
          <div className="flex items-center justify-between border-b border-zinc-200 dark:border-[#1f1f1f] pb-3">
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Security Alerts</h3>
            <button onClick={() => onNavigate("alerts")} className="text-xs text-zinc-500 hover:text-zinc-700 dark:text-zinc-300 transition-colors cursor-pointer">
              VIEW ALL
            </button>
          </div>

          <div className="space-y-0">
            {alerts.length === 0 ? (
              <div className="text-center py-6 text-xs text-zinc-500 font-mono">No active alerts.</div>
            ) : (
              alerts.slice(0, 5).map((alert, idx) => (
                <div key={alert.id} className={`py-3 flex items-start space-x-3 ${idx !== 0 ? "border-t border-zinc-200 dark:border-[#1f1f1f]" : ""}`}>
                  <div className={`mt-0.5 w-1.5 h-1.5 rounded-full ${
                    alert.severity === "CRITICAL" ? "bg-red-500" :
                    alert.severity === "HIGH" ? "bg-orange-500" : "bg-blue-500"
                  }`} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-zinc-800 dark:text-zinc-200 truncate">{alert.title}</span>
                      <span className="text-[10px] text-zinc-600 font-mono">
                        {alert.createdAt || alert.timestamp
                          ? new Date(alert.createdAt || alert.timestamp!).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
                          : "--:--"}
                      </span>
                    </div>
                    <p className="text-[11px] text-zinc-500 mt-0.5 line-clamp-1">{alert.message}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Network Traffic */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-4">
          <div className="flex items-center justify-between border-b border-zinc-200 dark:border-[#1f1f1f] pb-3">
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Network Telemetry</h3>
            <button onClick={() => onNavigate("network")} className="text-xs text-zinc-500 hover:text-zinc-700 dark:text-zinc-300 transition-colors cursor-pointer">
              VIEW FEED
            </button>
          </div>

          <div className="space-y-0">
            {networkEvents.length === 0 ? (
              <div className="text-center py-6 text-xs text-zinc-500 font-mono">No network events recorded.</div>
            ) : (
              networkEvents.slice(0, 5).map((evt, idx) => (
                <div key={evt.id} className={`py-3 flex items-center justify-between gap-2 ${idx !== 0 ? "border-t border-zinc-200 dark:border-[#1f1f1f]" : ""}`}>
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] sm:text-xs font-bold text-zinc-800 dark:text-zinc-200 font-mono truncate">
                      {evt.sourceIp} <span className="text-zinc-600">→</span> {evt.destinationIp}
                    </div>
                    <div className="text-[10px] sm:text-[11px] text-zinc-500 mt-0.5 truncate">{evt.eventType}</div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="text-[11px] font-mono font-bold text-zinc-700 dark:text-zinc-300">{evt.bandwidthMbps} Mbps</div>
                    <div className="text-[10px] text-zinc-600 font-mono">{evt.protocol}:{evt.port}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Recent Scan History (Per-User Saved Records) */}
      <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-4">
        <div className="flex items-center justify-between border-b border-zinc-200 dark:border-[#1f1f1f] pb-3 gap-2">
          <div>
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Your Scan History</h3>
            <p className="text-[11px] text-zinc-500 mt-0.5">
              {user?.email
                ? `Saved URL, malware, and email scans for ${user.email}`
                : "Sign in to record scans here and manage your scan history."}
            </p>
          </div>
          {user?.email && recentScans.length > 0 && !isReadOnly && (
            <button
              type="button"
              onClick={handleClearAllScans}
              disabled={clearingAll}
              className="px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/30 text-[11px] font-mono font-bold flex items-center space-x-1.5 transition-colors cursor-pointer disabled:opacity-50 shrink-0"
            >
              <Trash2 size={12} />
              <span>{clearingAll ? "Clearing..." : "Clear All"}</span>
            </button>
          )}
        </div>

        {recentScans.length === 0 ? (
          <div className="py-8 text-center text-xs text-zinc-500 font-mono">
            {user?.email
              ? "No scans recorded yet. Run a URL, malware, email, or quick scan to populate your dashboard."
              : "No account signed in."}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-[#1f1f1f] text-[10px] uppercase text-zinc-500">
                  <th className="pb-2 pr-3">Type</th>
                  <th className="pb-2 pr-3">Target</th>
                  <th className="pb-2 pr-3">Verdict</th>
                  <th className="pb-2 pr-3">Score</th>
                  <th className="pb-2 pr-3">Time</th>
                  <th className="pb-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-[#1f1f1f]">
                {recentScans.slice(0, 15).map((item) => (
                  <tr key={`${item.kind}_${item.id}`} className="hover:bg-zinc-50 dark:hover:bg-[#141414] transition-colors">
                    <td className="py-2.5 pr-3 uppercase text-[10px] text-zinc-400 font-bold">
                      {item.kind}
                    </td>
                    <td
                      className="py-2.5 pr-3 text-zinc-900 dark:text-zinc-200 truncate max-w-[260px] cursor-pointer hover:text-emerald-400"
                      onClick={() => onNavigate(item.tab)}
                      title={item.label}
                    >
                      {item.label}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          item.isThreat
                            ? "bg-rose-500/10 text-rose-400 border border-rose-500/20"
                            : "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                        }`}
                      >
                        {item.verdict}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-zinc-700 dark:text-zinc-300">{item.score}</td>
                    <td className="py-2.5 pr-3 text-zinc-500 whitespace-nowrap">
                      {new Date(item.timestamp).toLocaleString([], {
                        month: "short",
                        day: "numeric",
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </td>
                    <td className="py-2.5 text-right">
                      {!isReadOnly && (
                        <button
                          type="button"
                          onClick={() => handleDeleteScan(item.kind, item.id)}
                          disabled={deletingId === item.id}
                          className="p-1.5 rounded hover:bg-rose-500/15 text-zinc-500 hover:text-rose-400 transition-colors cursor-pointer disabled:opacity-40"
                          title="Delete scan record"
                          aria-label="Delete scan record"
                        >
                          <Trash2 size={13} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
