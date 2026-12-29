import React, { useState, useEffect } from "react";
import { FileText, Bug, RefreshCw, Layers, MailWarning, FileDown, Trash2 } from "lucide-react";
import { PhishingScan, MalwareScan, EmailAnalysisResult } from "../../types";
import {
  fetchPhishingHistory,
  fetchMalwareHistory,
  fetchEmailHistory,
  deletePhishingScan,
  deleteMalwareScan,
  deleteEmailScan,
  clearPhishingHistory,
  clearMalwareHistory,
  clearEmailHistory,
  notifyScansUpdated,
  fetchAlerts,
  fetchNetworkEvents,
  fetchThreatIntel,
  fetchDashboardSummary,
} from "../../services/api";
import { downloadSecurityOverviewPDF } from "../../utils/pdfExport";
import { useAuth } from "../../context/AuthContext";

export default function HistoryView() {
  const { user } = useAuth();
  const [phishingHistory, setPhishingHistory] = useState<PhishingScan[]>([]);
  const [malwareHistory, setMalwareHistory] = useState<MalwareScan[]>([]);
  const [emailHistory, setEmailHistory] = useState<EmailAnalysisResult[]>([]);
  const [activeTab, setActiveTab] = useState<"phishing" | "malware" | "email">("phishing");
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [clearing, setClearing] = useState(false);

  const loadData = async () => {
    setLoading(true);
    try {
      const [phish, mal, em] = await Promise.all([
        user?.email ? fetchPhishingHistory(user.email).catch(() => []) : Promise.resolve([]),
        user?.email ? fetchMalwareHistory(user.email).catch(() => []) : Promise.resolve([]),
        user?.email ? fetchEmailHistory(user.email).catch(() => []) : Promise.resolve([]),
      ]);
      setPhishingHistory(Array.isArray(phish) ? phish : []);
      setMalwareHistory(Array.isArray(mal) ? mal : []);
      setEmailHistory(Array.isArray(em) ? em : []);
    } catch {} finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [user]);

  const handleDeleteEntry = async (kind: "phishing" | "malware" | "email", id: string) => {
    if (!user?.email) return;
    setDeletingId(id);
    try {
      if (kind === "phishing") {
        await deletePhishingScan(id, user.email);
        setPhishingHistory((prev) => prev.filter((item) => item.id !== id));
      } else if (kind === "malware") {
        await deleteMalwareScan(id, user.email);
        setMalwareHistory((prev) => prev.filter((item) => item.id !== id));
      } else {
        await deleteEmailScan(id, user.email);
        setEmailHistory((prev) => prev.filter((item) => item.id !== id));
      }
      notifyScansUpdated();
    } catch (e) {
      console.error("Failed to delete scan record:", e);
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearActiveTab = async () => {
    if (!user?.email) return;
    const count = activeTab === "phishing" ? phishingHistory.length : activeTab === "malware" ? malwareHistory.length : emailHistory.length;
    if (count === 0) return;
    if (!confirm(`Delete all of your ${activeTab} scan history?`)) return;
    setClearing(true);
    try {
      if (activeTab === "phishing") {
        await clearPhishingHistory(user.email);
        setPhishingHistory([]);
      } else if (activeTab === "malware") {
        await clearMalwareHistory(user.email);
        setMalwareHistory([]);
      } else {
        await clearEmailHistory(user.email);
        setEmailHistory([]);
      }
      notifyScansUpdated();
    } catch (e) {
      console.error("Failed to clear scan history:", e);
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 rounded-xl bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 shadow-xs">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold font-mono text-zinc-900 dark:text-zinc-100 flex items-center space-x-2">
              <FileText size={22} className="text-blue-400" />
              <span>Forensic Audit & Scan Logs</span>
            </h1>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 font-bold border border-blue-500/20">
              AUDIT TRAILS
            </span>
          </div>
          <p className="text-xs text-zinc-500 mt-1">
            {user?.email
              ? `Personal audit logs recorded for authenticated operator ${user.email}.`
              : "Sign in to access immutable forensic audit logs and historical scan records."}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={async () => {
              const [summary, alerts, networkEvents, threatIntel] = await Promise.all([
                fetchDashboardSummary().catch(() => null),
                fetchAlerts().catch(() => []),
                fetchNetworkEvents().catch(() => []),
                fetchThreatIntel().catch(() => []),
              ]);
              await downloadSecurityOverviewPDF({
                summary,
                alerts,
                networkEvents,
                threatIntel,
                phishingScans: phishingHistory,
                malwareScans: malwareHistory,
                emailScans: emailHistory,
                generatedBy: user?.displayName || user?.email || "SOC Lead Analyst",
                reportTemplate: "COMPLIANCE",
              });
            }}
            className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold flex items-center space-x-1.5 cursor-pointer"
          >
            <FileDown size={13} />
            <span>EXPORT AUDIT PDF</span>
          </button>
          <button
            onClick={loadData}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-900 hover:bg-zinc-200 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 text-xs font-mono border border-zinc-200 dark:border-zinc-800 flex items-center space-x-1.5 transition-colors disabled:opacity-50 cursor-pointer w-fit"
          >
            <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
            <span>SYNC LOGS</span>
          </button>
          {user?.email && (
            <button
              type="button"
              onClick={handleClearActiveTab}
              disabled={clearing}
              className="px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 text-xs font-mono font-bold border border-rose-500/30 flex items-center space-x-1.5 transition-colors disabled:opacity-50 cursor-pointer w-fit"
            >
              <Trash2 size={12} />
              <span>{clearing ? "CLEARING..." : "CLEAR TAB"}</span>
            </button>
          )}
        </div>
      </div>

      {/* Tab Switcher */}
      <div className="flex items-center space-x-2 border-b border-zinc-200 dark:border-zinc-800 pb-3">
        <button
          onClick={() => setActiveTab("phishing")}
          className={`flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
            activeTab === "phishing"
              ? "bg-emerald-600 text-white font-semibold"
              : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
          }`}
        >
          <Layers size={14} />
          <span>Phishing URL Audits ({phishingHistory.length})</span>
        </button>
        <button
          onClick={() => setActiveTab("malware")}
          className={`flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
            activeTab === "malware"
              ? "bg-amber-600 text-white font-semibold"
              : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
          }`}
        >
          <Bug size={14} />
          <span>Malware Payload Audits ({malwareHistory.length})</span>
        </button>
        <button
          onClick={() => setActiveTab("email")}
          className={`flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
            activeTab === "email"
              ? "bg-blue-600 text-white font-semibold"
              : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
          }`}
        >
          <MailWarning size={14} />
          <span>Email Phishing Audits ({emailHistory.length})</span>
        </button>
      </div>

      {/* Log Feed */}
      <div className="space-y-3">
        {activeTab === "phishing" && (
          <div className="space-y-3">
            {phishingHistory.map((scan) => (
              <div
                key={scan.id}
                className="p-4 rounded-xl bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 space-y-2"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center space-x-2">
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                      scan.classification === "PHISHING" ? "bg-rose-500/10 text-rose-400 border border-rose-500/20" :
                      scan.classification === "SUSPICIOUS" ? "bg-amber-500/10 text-amber-400 border border-amber-500/20" : "bg-emerald-500/10 text-emerald-400"
                    }`}>
                      {scan.classification}
                    </span>
                    <span className="text-xs font-mono font-bold text-zinc-900 dark:text-zinc-100 truncate max-w-md">
                      {scan.url}
                    </span>
                  </div>
                  <div className="flex items-center space-x-4 text-xs font-mono">
                    <span className="text-zinc-500">{new Date(scan.scannedAt).toLocaleString()}</span>
                    <span className="font-bold text-zinc-300">{scan.riskScore}/100</span>
                    {user?.email && (
                      <button
                        type="button"
                        onClick={() => handleDeleteEntry("phishing", scan.id)}
                        disabled={deletingId === scan.id}
                        className="p-1.5 rounded hover:bg-rose-500/15 text-zinc-500 hover:text-rose-400 transition-colors cursor-pointer disabled:opacity-40"
                        title="Delete record"
                        aria-label="Delete record"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>
                {scan.aiExplanation && (
                  <p className="text-xs text-zinc-500 font-sans leading-relaxed pt-1">
                    {scan.aiExplanation}
                  </p>
                )}
              </div>
            ))}
            {phishingHistory.length === 0 && (
              <div className="p-8 text-center text-xs text-zinc-500 font-mono bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 rounded-xl">
                {user ? "No phishing scan records found for this account." : "Please sign in to view personal scan audit logs."}
              </div>
            )}
          </div>
        )}

        {activeTab === "malware" && (
          <div className="space-y-3">
            {malwareHistory.map((scan) => (
              <div
                key={scan.id}
                className="p-4 rounded-xl bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 space-y-2"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center space-x-2">
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                      scan.malicious ? "bg-rose-500/10 text-rose-400 border border-rose-500/20" : "bg-emerald-500/10 text-emerald-400"
                    }`}>
                      {scan.malicious ? "MALICIOUS" : "BENIGN"}
                    </span>
                    <span className="text-xs font-mono font-bold text-zinc-900 dark:text-zinc-100">
                      {scan.filename}
                    </span>
                  </div>
                  <div className="flex items-center space-x-4 text-xs font-mono">
                    <span className="text-zinc-500">{new Date(scan.scannedAt).toLocaleString()}</span>
                    <span className="text-rose-400 font-bold">{scan.detectionCount} / {scan.totalEngines} Flagged</span>
                    {user?.email && (
                      <button
                        type="button"
                        onClick={() => handleDeleteEntry("malware", scan.id)}
                        disabled={deletingId === scan.id}
                        className="p-1.5 rounded hover:bg-rose-500/15 text-zinc-500 hover:text-rose-400 transition-colors cursor-pointer disabled:opacity-40"
                        title="Delete record"
                        aria-label="Delete record"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>
                <div className="text-[11px] font-mono text-zinc-500 truncate">
                  SHA-256: {scan.sha256}
                </div>
              </div>
            ))}
            {malwareHistory.length === 0 && (
              <div className="p-8 text-center text-xs text-zinc-500 font-mono bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 rounded-xl">
                {user ? "No malware scan records found for this account." : "Please sign in to view personal scan audit logs."}
              </div>
            )}
          </div>
        )}

        {activeTab === "email" && (
          <div className="space-y-3">
            {emailHistory.map((scan) => (
              <div
                key={scan.id}
                className="p-4 rounded-xl bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 space-y-2"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center space-x-2">
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                      scan.verdict === "PHISHING" ? "bg-rose-500/10 text-rose-400 border border-rose-500/20" :
                      scan.verdict === "SUSPICIOUS" ? "bg-amber-500/10 text-amber-400 border border-amber-500/20" :
                      "bg-emerald-500/10 text-emerald-400"
                    }`}>
                      {scan.verdict}
                    </span>
                    <span className="text-xs font-mono font-bold text-zinc-900 dark:text-zinc-100 truncate max-w-md">
                      {scan.headers.subject}
                    </span>
                  </div>
                  <div className="flex items-center space-x-4 text-xs font-mono">
                    <span className="text-zinc-500">{new Date(scan.analyzedAt).toLocaleString()}</span>
                    <span className="font-bold text-zinc-300">{scan.riskScore}/100</span>
                    {user?.email && (
                      <button
                        type="button"
                        onClick={() => handleDeleteEntry("email", scan.id)}
                        disabled={deletingId === scan.id}
                        className="p-1.5 rounded hover:bg-rose-500/15 text-zinc-500 hover:text-rose-400 transition-colors cursor-pointer disabled:opacity-40"
                        title="Delete record"
                        aria-label="Delete record"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>
                <div className="text-[11px] font-mono text-zinc-500">
                  From: {scan.headers.fromAddress || scan.headers.fromRaw}  |  SPF: {scan.authChecks.spf.status} • DKIM: {scan.authChecks.dkim.status} • DMARC: {scan.authChecks.dmarc.status}
                </div>
              </div>
            ))}
            {emailHistory.length === 0 && (
              <div className="p-8 text-center text-xs text-zinc-500 font-mono bg-white dark:bg-[#111111] border border-zinc-200 dark:border-zinc-800 rounded-xl">
                No email phishing inspections recorded yet.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
