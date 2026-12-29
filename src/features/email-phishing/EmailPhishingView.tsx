import React, { useState, useEffect, useRef } from "react";
import {
  MailWarning,
  Upload,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  FileDown,
  Link2,
  Paperclip,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  XCircle,
  Trash2,
} from "lucide-react";
import { EmailAnalysisResult } from "../../types";
import { analyzeEmailApi, fetchEmailHistory, deleteEmailScan, clearEmailHistory, notifyScansUpdated } from "../../services/api";
import { downloadEmailAuditPDF } from "../../utils/pdfExport";
import { useAuth } from "../../context/AuthContext";


export default function EmailPhishingView() {
  const { user, isReadOnly } = useAuth();
  const canMutate = !isReadOnly;
  const [mode, setMode] = useState<"upload" | "paste">("upload");
  const [rawInput, setRawInput] = useState("");
  const [filename, setFilename] = useState("pasted_email.eml");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);
  const [history, setHistory] = useState<EmailAnalysisResult[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [showRawHeaders, setShowRawHeaders] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [clearing, setClearing] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (user?.email) {
      fetchEmailHistory(user.email)
        .then((rows) => setHistory(Array.isArray(rows) ? rows : []))
        .catch(() => {});
    } else {
      setHistory([]);
    }
  }, [user]);

  const handleDeleteEmailScan = async (id: string) => {
    if (!user?.email) {
      setHistory((prev) => prev.filter((item) => item.id !== id));
      if (result?.id === id) setResult(null);
      return;
    }
    setDeletingId(id);
    try {
      await deleteEmailScan(id, user.email);
      setHistory((prev) => prev.filter((item) => item.id !== id));
      if (result?.id === id) setResult(null);
      notifyScansUpdated();
    } catch (err: any) {
      setError(err?.message || "Failed to delete email scan record.");
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearEmailHistory = async () => {
    if (history.length === 0) return;
    if (!user?.email) {
      setHistory([]);
      return;
    }
    if (!confirm("Delete all of your saved email scan history?")) return;
    setClearing(true);
    try {
      await clearEmailHistory(user.email);
      setHistory([]);
      notifyScansUpdated();
    } catch (err: any) {
      setError(err?.message || "Failed to clear email scan history.");
    } finally {
      setClearing(false);
    }
  };

  const runAnalysis = async (content: string, name: string) => {
    if (!canMutate) {
      setError("Read-only Security Viewer role cannot run new email scans.");
      return;
    }
    if (!content.trim()) {
      setError("Please upload an .eml file or paste raw email content.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const analyzed = await analyzeEmailApi(content, name, user?.email || undefined);
      setResult(analyzed);
      setHistory((prev) => [analyzed, ...prev.filter((h) => h.id !== analyzed.id)]);
      if (user?.email) {
        notifyScansUpdated();
      }
    } catch (err: any) {
      setError(err?.message || "Email analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleFileSelected = async (file: File) => {
    if (file.size > 5 * 1024 * 1024) {
      setError("File exceeds 5 MB limit.");
      return;
    }
    try {
      const text = await file.text();
      setFilename(file.name);
      setRawInput(text);
      await runAnalysis(text, file.name);
    } catch {
      setError("Could not read email file content.");
    }
  };

  const getAuthBadgeClass = (status: string) => {
    if (status === "PASS") return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
    if (status === "FAIL" || status === "SOFTFAIL" || status === "PERMERROR")
      return "bg-rose-500/10 text-rose-400 border-rose-500/30";
    return "bg-amber-500/10 text-amber-400 border-amber-500/30";
  };

  const getVerdictColor = (verdict: string) => {
    if (verdict === "PHISHING") return "text-rose-400 border-rose-500/30 bg-rose-500/10";
    if (verdict === "SUSPICIOUS") return "text-amber-400 border-amber-500/30 bg-amber-500/10";
    return "text-emerald-400 border-emerald-500/30 bg-emerald-500/10";
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="p-6 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex flex-col md:flex-row md:items-start justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2.5">
            <h1 className="text-xl font-bold font-mono text-zinc-100">
              Email Phishing Analyzer
            </h1>
          </div>
          <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">
            Inspect uploaded <span className="font-mono text-zinc-300">.eml</span> files or raw headers to verify SPF, DKIM, and DMARC alignment (with live DNS checks), detect display-name spoofing, and score embedded links safely.
          </p>
        </div>

      </div>

      {/* Mode Switch + Input Area */}
      <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-4">
        <div className="flex items-center space-x-2">
          <button
            type="button"
            onClick={() => setMode("upload")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold transition-colors cursor-pointer ${
              mode === "upload"
                ? "bg-white text-zinc-950"
                : "bg-[#141416] text-zinc-400 border border-zinc-800 hover:text-zinc-200"
            }`}
          >
            Upload .EML File
          </button>
          <button
            type="button"
            onClick={() => setMode("paste")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold transition-colors cursor-pointer ${
              mode === "paste"
                ? "bg-white text-zinc-950"
                : "bg-[#141416] text-zinc-400 border border-zinc-800 hover:text-zinc-200"
            }`}
          >
            Paste Raw Headers / Body
          </button>
        </div>

        {mode === "upload" ? (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              if (e.dataTransfer.files?.[0]) handleFileSelected(e.dataTransfer.files[0]);
            }}
            className={`py-10 px-6 rounded-xl border border-dashed flex flex-col items-center justify-center text-center transition-colors ${
              isDragging
                ? "border-emerald-500 bg-emerald-500/5"
                : "border-zinc-800 bg-[#141416]/50 hover:border-zinc-700"
            }`}
          >
            <Upload size={22} className="text-zinc-500 mb-2" />
            <h3 className="text-sm font-bold font-mono text-zinc-200">
              Drag & Drop Email File (.eml / .txt)
            </h3>
            <p className="text-xs text-zinc-500 mt-1">
              Parsed safely as plain text — raw HTML and attachments are never executed.
            </p>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={loading || !canMutate}
              className="mt-4 px-5 py-2 rounded-lg bg-white hover:bg-zinc-100 text-zinc-950 font-bold text-xs uppercase font-mono flex items-center space-x-2 cursor-pointer disabled:opacity-50"
            >
              {loading ? <RefreshCw size={13} className="animate-spin" /> : <MailWarning size={13} />}
              <span>{loading ? "ANALYZING..." : !canMutate ? "READ-ONLY VIEW" : "SELECT .EML FILE"}</span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".eml,.txt,.msg,message/rfc822,text/plain"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.[0]) handleFileSelected(e.target.files[0]);
              }}
            />
          </div>
        ) : (
          <div className="space-y-3">
            <textarea
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              disabled={!canMutate}
              rows={8}
              placeholder={'Paste full RFC 5322 email headers & body here...\nFrom: "PayPal" <alert@evil.tk>\nAuthentication-Results: spf=fail dkim=fail dmarc=fail'}
              className="w-full rounded-lg bg-[#09090b] border border-zinc-800 p-3.5 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-emerald-500 disabled:opacity-60"
            />
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => runAnalysis(rawInput, filename || "pasted_email.eml")}
                disabled={loading || !rawInput.trim() || !canMutate}
                className="px-5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs font-mono uppercase flex items-center space-x-2 cursor-pointer disabled:opacity-50"
              >
                {loading && <RefreshCw size={13} className="animate-spin" />}
                <span>{loading ? "ANALYZING..." : !canMutate ? "READ-ONLY VIEW" : "ANALYZE EMAIL"}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono flex items-center space-x-2">
          <AlertTriangle size={14} />
          <span>{error}</span>
        </div>
      )}

      {/* Results Panel */}
      {result && (
        <div className="space-y-5">
          {/* Top Verdict + Summary */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-4 rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 flex flex-col items-center justify-between text-center">
              <div className="w-full flex items-center justify-between text-[10px] font-mono text-zinc-500 uppercase">
                <span>Email Verdict</span>
                <span>{new Date(result.analyzedAt).toLocaleTimeString()}</span>
              </div>
              <div className="my-5 w-32 h-32 rounded-full border-4 border-zinc-800 bg-zinc-950 flex flex-col items-center justify-center">
                <span className={`text-3xl font-bold font-mono ${result.verdict === "PHISHING" ? "text-rose-400" : result.verdict === "SUSPICIOUS" ? "text-amber-400" : "text-emerald-400"}`}>
                  {result.riskScore}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 uppercase">Risk / 100</span>
              </div>
              <span className={`px-4 py-1 rounded text-xs font-mono font-bold border ${getVerdictColor(result.verdict)}`}>
                {result.verdict}
              </span>
              <button
                type="button"
                onClick={() => downloadEmailAuditPDF(result)}
                className="mt-4 w-full py-2 rounded-lg bg-[#141416] hover:bg-[#1d1d20] border border-zinc-700 text-zinc-200 font-mono text-[11px] font-bold flex items-center justify-center space-x-1.5 cursor-pointer"
              >
                <FileDown size={13} />
                <span>Export Forensic PDF</span>
              </button>
            </div>

            <div className="lg:col-span-8 rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-[10px] font-mono text-zinc-500 uppercase">Subject ({result.filename})</div>
                  <h2 className="text-base font-bold font-mono text-zinc-100 mt-0.5">{result.headers.subject}</h2>
                </div>
                <div className="flex flex-wrap items-center justify-end gap-1.5 shrink-0">
                  {result.renderEngine && (
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                        result.renderEngine.status === "ONLINE"
                          ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                          : "bg-amber-500/10 border-amber-500/30 text-amber-400"
                      }`}
                      title={result.renderEngine.endpoint}
                    >
                      {result.renderEngine.status === "ONLINE"
                        ? `Render Email API (${result.renderEngine.latencyMs}ms)`
                        : `Local Fallback (${result.renderEngine.cloudStatus})`}
                    </span>
                  )}
                  {typeof result.phishingProbability === "number" && (
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded border font-bold ${
                        result.phishingProbability >= 62
                          ? "bg-rose-500/10 border-rose-500/30 text-rose-400"
                          : result.phishingProbability >= 36
                          ? "bg-amber-500/10 border-amber-500/30 text-amber-400"
                          : "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                      }`}
                    >
                      URL ML Max: {result.phishingProbability}%
                    </span>
                  )}
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-400">
                    {result.headers.relayCount} hop(s)
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70">
                  <div className="text-[10px] text-zinc-500 uppercase">From (Display + Address)</div>
                  <div className="text-zinc-200 mt-1 break-all">{result.headers.fromRaw || "Missing"}</div>
                </div>
                <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800/70">
                  <div className="text-[10px] text-zinc-500 uppercase">Reply-To / Return-Path</div>
                  <div className="text-zinc-300 mt-1 break-all">
                    {result.headers.replyToAddress || "—"} | {result.headers.returnPathDomain || "—"}
                  </div>
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800/70 text-xs font-mono text-zinc-300 leading-relaxed space-y-2">
                <div>{result.summary}</div>
                {result.aiExplanation && result.aiExplanation !== result.summary && (
                  <div className="pt-2 border-t border-zinc-800/70 space-y-1">
                    <div className="text-[10px] uppercase tracking-wider text-emerald-400 font-bold">
                      {result.aiSource === "GEMINI"
                        ? `AI Analyst Summary (${result.aiModel || "Gemini"})`
                        : "Automated Analyst Summary"}
                    </div>
                    <div className="text-zinc-300">{result.aiExplanation}</div>
                  </div>
                )}
              </div>

              {result.urgencySignals.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {result.urgencySignals.map((sig) => (
                    <span key={sig} className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20">
                      {sig}
                    </span>
                  ))}
                </div>
              )}

              {Array.isArray(result.url_flags) && result.url_flags.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[10px] font-mono uppercase text-zinc-500 mr-1">URL Flags:</span>
                  {result.url_flags.map((flag) => (
                    <span key={flag} className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-900 text-zinc-300 border border-zinc-800">
                      {flag}
                    </span>
                  ))}
                </div>
              )}

              {Array.isArray(result.warnings) && result.warnings.length > 0 && (
                <div className="space-y-1.5">
                  {result.warnings.map((warn, i) => (
                    <div key={i} className="px-3 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-300 text-[11px] font-mono flex items-center gap-2">
                      <AlertTriangle size={12} className="shrink-0" />
                      <span>{warn}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* SPF / DKIM / DMARC Authentication Row */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {[result.authChecks.spf, result.authChecks.dkim, result.authChecks.dmarc].map((check) => (
              <div key={check.protocol} className="p-4 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-bold font-mono text-zinc-100">{check.protocol}</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${getAuthBadgeClass(check.status)}`}>
                    {check.status}
                  </span>
                </div>
                <p className="text-xs text-zinc-400 leading-relaxed">{check.details}</p>
                <div className="pt-2 border-t border-zinc-800/60 text-[10px] font-mono space-y-1 text-zinc-500">
                  <div className="truncate" title={check.headerEvidence}>Header: {check.headerEvidence}</div>
                  <div className="flex items-center space-x-1.5">
                    {check.dnsRecordFound ? (
                      <CheckCircle2 size={11} className="text-emerald-400 shrink-0" />
                    ) : (
                      <XCircle size={11} className="text-zinc-600 shrink-0" />
                    )}
                    <span>Live DNS Record: {check.dnsRecordFound ? "Published" : "Not detected"}</span>
                  </div>
                  {check.dnsRecordSnippet && (
                    <div className="text-[10px] text-zinc-400 bg-[#09090b] p-1.5 rounded border border-zinc-800 truncate" title={check.dnsRecordSnippet}>
                      {check.dnsRecordSnippet}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>

          {/* Spoofing Flags */}
          <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold font-mono text-zinc-100 flex items-center space-x-2">
                <ShieldAlert size={16} className={result.spoofingFlags.length > 0 ? "text-rose-400" : "text-emerald-400"} />
                <span>Display-Name Spoofing & Identity Checks ({result.spoofingFlags.length})</span>
              </h3>
            </div>
            {result.spoofingFlags.length === 0 ? (
              <div className="p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/20 text-xs font-mono text-emerald-400">
                No display-name spoofing, brand impersonation, typosquatting, or header mismatches detected.
              </div>
            ) : (
              <div className="space-y-2">
                {result.spoofingFlags.map((flag, i) => (
                  <div key={i} className="p-3 rounded-lg bg-[#141416] border border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <div className="text-xs font-bold font-mono text-zinc-100">{flag.title}</div>
                      <div className="text-[11px] text-zinc-400 font-mono mt-0.5">{flag.evidence}</div>
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold shrink-0 w-fit border ${
                      flag.severity === "CRITICAL"
                        ? "bg-rose-500/10 text-rose-400 border-rose-500/30"
                        : flag.severity === "HIGH"
                        ? "bg-amber-500/10 text-amber-400 border-amber-500/30"
                        : "bg-blue-500/10 text-blue-400 border-blue-500/30"
                    }`}>
                      {flag.severity}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Links & Attachments */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-3">
              <h3 className="text-sm font-bold font-mono text-zinc-100 flex items-center space-x-2">
                <Link2 size={15} className="text-zinc-400" />
                <span>Extracted Links ({result.links.length})</span>
              </h3>
              {result.links.length === 0 ? (
                <p className="text-xs font-mono text-zinc-500">No URLs found in email body.</p>
              ) : (
                <div className="space-y-2 max-h-64 overflow-y-auto">
                  {result.links.map((link, idx) => (
                    <div key={idx} className="p-2.5 rounded-lg bg-[#141416] border border-zinc-800 text-xs font-mono space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-zinc-200 truncate" title={link.url}>{link.url}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {typeof link.mlPhishingProbability === "number" && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-zinc-900 border border-zinc-700 text-zinc-300">
                              ML {link.mlPhishingProbability}%
                            </span>
                          )}
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${getVerdictColor(link.classification)}`}>
                            {link.classification} ({link.riskScore})
                          </span>
                        </div>
                      </div>
                      {link.reasons.length > 0 && (
                        <div className="text-[10px] text-zinc-500">{link.reasons.join(" • ")}</div>
                      )}
                      {Array.isArray(link.url_flags) && link.url_flags.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {link.url_flags.map((flag) => (
                            <span key={flag} className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[9px] text-zinc-400">
                              {flag}
                            </span>
                          ))}
                        </div>
                      )}
                      {Array.isArray(link.warnings) && link.warnings.length > 0 && (
                        <div className="text-[10px] text-amber-400">{link.warnings.join(" ")}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 p-5 space-y-3">
              <h3 className="text-sm font-bold font-mono text-zinc-100 flex items-center space-x-2">
                <Paperclip size={15} className="text-zinc-400" />
                <span>Attachment Risk ({result.attachments.length})</span>
              </h3>
              {result.attachments.length === 0 ? (
                <p className="text-xs font-mono text-zinc-500">No attachments referenced in MIME headers.</p>
              ) : (
                <div className="space-y-2">
                  {result.attachments.map((att, idx) => (
                    <div key={idx} className="p-2.5 rounded-lg bg-[#141416] border border-zinc-800 text-xs font-mono flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-zinc-200 font-bold truncate">{att.filename}</div>
                        <div className="text-[10px] text-zinc-500 mt-0.5">{att.reason}</div>
                        {(typeof att.sizeBytes === "number" || att.sha256) && (
                          <div className="text-[10px] text-zinc-500 mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
                            {typeof att.sizeBytes === "number" && <span>Size: {att.sizeBytes} B</span>}
                            {att.sha256 && <span className="truncate max-w-[260px]" title={att.sha256}>SHA-256: {att.sha256.slice(0, 16)}...</span>}
                          </div>
                        )}
                      </div>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 border ${
                        att.riskLevel === "CRITICAL" ? "bg-rose-500/10 text-rose-400 border-rose-500/30" :
                        att.riskLevel === "HIGH" ? "bg-amber-500/10 text-amber-400 border-amber-500/30" :
                        "bg-zinc-800 text-zinc-300 border-zinc-700"
                      }`}>
                        {att.riskLevel}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              <div className="pt-2 border-t border-zinc-800/70">
                <div className="text-[10px] font-mono text-zinc-500 uppercase mb-1">Recommended SOC Actions</div>
                <ul className="space-y-1 text-xs text-zinc-300 list-disc list-inside">
                  {result.recommendations.map((rec, i) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          {/* Collapsible Raw Headers */}
          <div className="rounded-xl bg-[#0f0f10] border border-zinc-800/80 overflow-hidden">
            <button
              type="button"
              onClick={() => setShowRawHeaders(!showRawHeaders)}
              className="w-full px-5 py-3 flex items-center justify-between text-xs font-mono font-bold text-zinc-300 hover:bg-[#141416] cursor-pointer"
            >
              <span>Raw RFC 5322 Header Evidence</span>
              {showRawHeaders ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
            </button>
            {showRawHeaders && (
              <pre className="p-4 bg-[#070708] border-t border-zinc-800 text-[11px] font-mono text-zinc-400 overflow-x-auto whitespace-pre-wrap break-all">
                {result.rawHeadersPreview}
              </pre>
            )}
          </div>
        </div>
      )}

      {/* History */}
      <div className="p-5 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center flex-wrap gap-2">
            <h2 className="text-sm font-bold font-mono text-zinc-100">Recent Email Inspections</h2>
          </div>
          <div className="flex items-center gap-3">
            {history.length > 0 && canMutate && (
              <button
                type="button"
                onClick={handleClearEmailHistory}
                disabled={clearing}
                className="px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/30 text-[10px] font-mono font-bold flex items-center space-x-1 transition-colors cursor-pointer disabled:opacity-50"
              >
                <Trash2 size={11} />
                <span>{clearing ? "Clearing..." : "Clear All"}</span>
              </button>
            )}
          </div>
        </div>
        {history.length === 0 ? (
          <div className="py-8 text-center text-xs font-mono text-zinc-500">
            No email scans yet. Upload an .eml file or paste raw email headers above to analyze.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-zinc-800 text-[10px] uppercase text-zinc-500">
                  <th className="pb-2">Subject / File</th>
                  <th className="pb-2">From</th>
                  <th className="pb-2">SPF / DKIM / DMARC</th>
                  <th className="pb-2">Verdict</th>
                  <th className="pb-2">Time</th>
                  <th className="pb-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/50">
                {history.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setResult(item)}
                    className="hover:bg-zinc-900/40 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 pr-3">
                      <div className="text-zinc-200 font-bold truncate max-w-xs">{item.headers.subject}</div>
                      <div className="text-[10px] text-zinc-500">{item.filename}</div>
                    </td>
                    <td className="py-2.5 pr-3 text-zinc-400 truncate max-w-[180px]">{item.headers.fromAddress || item.headers.fromRaw}</td>
                    <td className="py-2.5 pr-3 text-[10px] text-zinc-300">
                      {item.authChecks.spf.status} / {item.authChecks.dkim.status} / {item.authChecks.dmarc.status}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${getVerdictColor(item.verdict)}`}>
                        {item.verdict} ({item.riskScore})
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-zinc-500 whitespace-nowrap">
                      {new Date(item.analyzedAt).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                      {canMutate && (
                        <button
                          type="button"
                          onClick={() => handleDeleteEmailScan(item.id)}
                          disabled={deletingId === item.id}
                          className="p-1.5 rounded hover:bg-rose-500/15 text-zinc-500 hover:text-rose-400 transition-colors cursor-pointer disabled:opacity-40"
                          title="Delete email scan"
                          aria-label="Delete email scan"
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
