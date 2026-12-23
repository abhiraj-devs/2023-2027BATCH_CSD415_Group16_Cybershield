import React, { useState } from "react";
import { X, FileText, Download, ShieldCheck, Check, Filter, ClipboardCheck } from "lucide-react";
import {
  DashboardSummary,
  SecurityAlert,
  NetworkEvent,
  ThreatItem,
  PhishingScan,
  MalwareScan,
  EmailAnalysisResult,
} from "../types";
import { downloadSecurityOverviewPDF } from "../services/pdfExport";
import { fetchPhishingHistory, fetchMalwareHistory, fetchEmailHistory } from "../services/api";
import { useAuth } from "../context/AuthContext";

interface PDFExportModalProps {
  isOpen: boolean;
  onClose: () => void;
  summary: DashboardSummary | null;
  alerts: SecurityAlert[];
  networkEvents?: NetworkEvent[];
  threatIntel?: ThreatItem[];
  phishingScans?: PhishingScan[];
  malwareScans?: MalwareScan[];
  emailScans?: EmailAnalysisResult[];
}

export default function PDFExportModal({
  isOpen,
  onClose,
  summary,
  alerts,
  networkEvents = [],
  threatIntel = [],
  phishingScans,
  malwareScans,
  emailScans,
}: PDFExportModalProps) {
  const { user } = useAuth();
  const [template, setTemplate] = useState<"COMPLIANCE" | "INCIDENT">("COMPLIANCE");
  const [filterSeverity, setFilterSeverity] = useState<string>("ALL");
  const [includeScanLogs, setIncludeScanLogs] = useState<boolean>(true);
  const [includeComplianceMatrix, setIncludeComplianceMatrix] = useState<boolean>(true);
  const [includeNetwork, setIncludeNetwork] = useState<boolean>(true);
  const [includeIntel, setIncludeIntel] = useState<boolean>(true);
  const [analystName, setAnalystName] = useState<string>(user?.displayName || "SOC Lead Analyst");
  const [orgName, setOrgName] = useState<string>("CyberShield Enterprise SOC");
  const [isExporting, setIsExporting] = useState<boolean>(false);
  const [downloadSuccess, setDownloadSuccess] = useState<boolean>(false);

  if (!isOpen) return null;

  const filteredAlertsCount =
    filterSeverity === "ALL"
      ? alerts.length
      : alerts.filter((a) => a.severity.toUpperCase() === filterSeverity.toUpperCase()).length;

  const handleDownload = async () => {
    setIsExporting(true);
    try {
      const [ph, mw, em] = await Promise.all([
        phishingScans ? Promise.resolve(phishingScans) : fetchPhishingHistory(user?.email || undefined).catch(() => []),
        malwareScans ? Promise.resolve(malwareScans) : fetchMalwareHistory(user?.email || undefined).catch(() => []),
        emailScans ? Promise.resolve(emailScans) : fetchEmailHistory(user?.email || undefined).catch(() => []),
      ]);

      await downloadSecurityOverviewPDF({
        summary,
        alerts,
        networkEvents,
        threatIntel,
        phishingScans: ph,
        malwareScans: mw,
        emailScans: em,
        generatedBy: analystName,
        organizationName: orgName,
        reportTemplate: template,
        filterSeverity,
        includeScanLogs,
        includeComplianceMatrix,
        includeNetworkTelemetry: includeNetwork,
        includeThreatIntel: includeIntel,
      });

      setDownloadSuccess(true);
      setTimeout(() => {
        setDownloadSuccess(false);
        onClose();
      }, 1200);
    } catch (err) {
      console.error("Failed to generate PDF report:", err);
    } finally {
      setIsExporting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-xs">
      <div
        className="w-full max-w-lg bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 rounded-xl shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between p-4 sm:p-5 border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <ClipboardCheck size={18} />
            </div>
            <div>
              <h2 className="text-sm sm:text-base font-bold text-zinc-900 dark:text-zinc-100">
                Export PDF Compliance Audit Report
              </h2>
              <p className="text-[11px] text-zinc-500 font-mono">
                SHA-256 sealed ISO 27001 / SOC 2 / NIST CSF audit bundle
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
          >
            <X size={18} />
          </button>
        </div>

        <div className="p-5 space-y-4 text-xs max-h-[70vh] overflow-y-auto">
          {/* Template Picker */}
          <div className="grid grid-cols-2 gap-2">
            {[
              { id: "COMPLIANCE" as const, title: "Compliance Audit", desc: "ISO 27001 / SOC 2 / NIST controls" },
              { id: "INCIDENT" as const, title: "Incident & Scan Log", desc: "Full alerts & scan evidence" },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => {
                  setTemplate(t.id);
                  setIncludeComplianceMatrix(t.id === "COMPLIANCE");
                }}
                className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                  template === t.id
                    ? "bg-emerald-500/10 border-emerald-500/50 text-emerald-300"
                    : "bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-400 hover:border-zinc-600"
                }`}
              >
                <div className="font-mono font-bold text-xs flex items-center space-x-1.5">
                  <FileText size={12} />
                  <span>{t.title}</span>
                </div>
                <div className="text-[10px] text-zinc-500 mt-1">{t.desc}</div>
              </button>
            ))}
          </div>

          {/* Severity Filter */}
          <div>
            <label className="block text-[11px] font-bold font-mono text-zinc-700 dark:text-zinc-300 uppercase tracking-wider mb-1.5 flex items-center justify-between">
              <span className="flex items-center space-x-1.5">
                <Filter size={12} className="text-zinc-400" />
                <span>Alert Severity Filter</span>
              </span>
              <span className="text-[10px] font-mono text-zinc-500">
                {filteredAlertsCount} of {alerts.length} alerts
              </span>
            </label>
            <div className="grid grid-cols-5 gap-1.5">
              {[
                { id: "ALL", label: "All" },
                { id: "CRITICAL", label: "Critical" },
                { id: "HIGH", label: "High" },
                { id: "MEDIUM", label: "Medium" },
                { id: "LOW", label: "Low" },
              ].map((tier) => (
                <button
                  key={tier.id}
                  type="button"
                  onClick={() => setFilterSeverity(tier.id)}
                  className={`py-1.5 px-2 rounded font-mono text-[11px] font-semibold border transition-colors cursor-pointer ${
                    filterSeverity === tier.id
                      ? "bg-emerald-600 text-white border-emerald-600"
                      : "bg-white dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-900"
                  }`}
                >
                  {tier.label}
                </button>
              ))}
            </div>
          </div>

          {/* Section Toggles */}
          <div className="space-y-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
            <label className="block text-[11px] font-bold font-mono text-zinc-700 dark:text-zinc-300 uppercase tracking-wider">
              Included Audit Sections
            </label>

            {[
              { label: "ISO 27001 / SOC 2 / NIST Control Mapping", checked: includeComplianceMatrix, set: setIncludeComplianceMatrix },
              { label: "Phishing, Malware & Email Scan Evidence Logs", checked: includeScanLogs, set: setIncludeScanLogs },
              { label: "Correlated Network Telemetry Flows", checked: includeNetwork, set: setIncludeNetwork },
              { label: "Live Threat Intelligence Indicators", checked: includeIntel, set: setIncludeIntel },
            ].map((item) => (
              <label
                key={item.label}
                className="flex items-center justify-between p-2.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 cursor-pointer"
              >
                <span className="flex items-center space-x-2 text-zinc-800 dark:text-zinc-200 font-medium">
                  <ShieldCheck size={14} className="text-emerald-500" />
                  <span>{item.label}</span>
                </span>
                <input
                  type="checkbox"
                  checked={item.checked}
                  onChange={(e) => item.set(e.target.checked)}
                  className="rounded border-zinc-400 text-emerald-600 w-4 h-4 cursor-pointer"
                />
              </label>
            ))}
          </div>

          {/* Attribution Fields */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <div>
              <label className="block text-[10px] font-bold font-mono text-zinc-500 uppercase tracking-wider mb-1">
                Organization
              </label>
              <input
                type="text"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-zinc-800 dark:text-zinc-200 font-mono text-xs focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label className="block text-[10px] font-bold font-mono text-zinc-500 uppercase tracking-wider mb-1">
                Auditor Sign-off
              </label>
              <input
                type="text"
                value={analystName}
                onChange={(e) => setAnalystName(e.target.value)}
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-zinc-800 dark:text-zinc-200 font-mono text-xs focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>
        </div>

        <div className="p-4 sm:p-5 bg-zinc-50 dark:bg-zinc-950 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-end space-x-2">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-lg text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-800 font-semibold text-xs transition-colors cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleDownload}
            disabled={isExporting}
            className={`px-4 py-2 rounded-lg font-bold text-xs flex items-center space-x-2 shadow-sm transition-all cursor-pointer ${
              downloadSuccess
                ? "bg-emerald-500 text-zinc-950"
                : "bg-emerald-600 hover:bg-emerald-500 text-white"
            }`}
          >
            {downloadSuccess ? (
              <>
                <Check size={14} />
                <span>Audit PDF Saved!</span>
              </>
            ) : isExporting ? (
              <span>Generating & Sealing PDF...</span>
            ) : (
              <>
                <Download size={14} />
                <span>Download Compliance PDF</span>
              </>
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
