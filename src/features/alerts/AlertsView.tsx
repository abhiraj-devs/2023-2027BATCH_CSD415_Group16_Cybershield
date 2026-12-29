import React, { useState, useEffect, useMemo, useRef, useCallback } from "react";
import {
  Bell,
  CheckCircle2,
  Send,
  Settings,
  FileDown,
  Search,
  RefreshCw,
  Lock,
  Trash2,
  Copy,
  Check,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  X,
  Clock,
  MessageSquare,
  CheckCheck,
  Sparkles,
  ScrollText,
  UserCheck,
  Paperclip,
  History,
} from "lucide-react";
import {
  AlertCounts,
  AlertIntegrationConfig,
  AlertLifecycleStatus,
  AlertSeverityLevel,
  EvidenceRefType,
  IncidentTimelineEntry,
  SecurityAlert,
} from "../../types";
import {
  apiClient,
  fetchAlertsWorkspace,
  acknowledgeAlert,
  updateAlertLifecycle,
  assignAlertAnalyst,
  addAlertEvidence,
  fetchAlertTimeline,
  bulkAcknowledgeAlerts,
  deleteAlertById,
  fetchAlertIntegrations,
  updateAlertIntegrations,
  testAlertIntegration,
  notifyScansUpdated,
  explainAlertWithAI,
  fetchAuditLogs,
  AuditLogEntryDto,
} from "../../services/api";
import { useAuth } from "../../context/AuthContext";

interface AlertsViewProps {
  onNavigate?: (tab: string, indicator?: string) => void;
}

const DEFAULT_COUNTS: AlertCounts = {
  total: 0,
  unacknowledged: 0,
  acknowledged: 0,
  investigating: 0,
  resolved: 0,
  falsePositive: 0,
  bySeverity: { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
  sources: [],
};

function isValidClientWebhookUrl(raw: string, channel: "discord" | "slack"): { valid: boolean; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true };
  if (trimmed.includes("…") || trimmed.includes("...")) return { valid: true };
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return { valid: false, error: "Webhook URL must use HTTPS." };
    if (parsed.username || parsed.password) return { valid: false, error: "Credentials in URL are prohibited." };
    if (parsed.search || parsed.hash) return { valid: false, error: "Query strings and fragments are not allowed." };
    const host = parsed.hostname.toLowerCase();
    if (channel === "discord") {
      const okHost =
        host === "discord.com" ||
        host === "discordapp.com" ||
        host === "canary.discord.com" ||
        host === "ptb.discord.com";
      if (!okHost || !/^\/api\/webhooks\/\d{6,25}\/[A-Za-z0-9._-]{8,128}$/.test(parsed.pathname)) {
        return { valid: false, error: "Invalid Discord webhook URL (/api/webhooks/<id>/<token>)." };
      }
      return { valid: true };
    }
    if (host !== "hooks.slack.com" || !/^\/services\/T[A-Za-z0-9]{2,24}\/B[A-Za-z0-9]{2,24}\/[A-Za-z0-9._-]{12,64}$/.test(parsed.pathname)) {
      return { valid: false, error: "Invalid Slack webhook URL (https://hooks.slack.com/services/T.../B.../key)." };
    }
    return { valid: true };
  } catch {
    return { valid: false, error: `Malformed ${channel} webhook URL.` };
  }
}

function getEffectiveStatus(alert: SecurityAlert): AlertLifecycleStatus {
  if (alert.status) return alert.status;
  return alert.acknowledged ? "ACKNOWLEDGED" : "NEW";
}

function getNormalizedSeverity(severity: SecurityAlert["severity"]): "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" {
  const upper = String(severity || "LOW").toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH" || upper === "MEDIUM") return upper;
  return "LOW";
}

function statusPillClasses(status: AlertLifecycleStatus): string {
  switch (status) {
    case "NEW":
      return "bg-red-500/15 text-red-400 border-red-500/30";
    case "INVESTIGATING":
      return "bg-amber-500/15 text-amber-400 border-amber-500/30";
    case "ACKNOWLEDGED":
      return "bg-blue-500/15 text-blue-400 border-blue-500/30";
    case "RESOLVED":
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
    case "FALSE_POSITIVE":
      return "bg-zinc-500/15 text-zinc-400 border-zinc-700";
  }
}

function severityPillClasses(sev: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"): string {
  switch (sev) {
    case "CRITICAL":
      return "text-red-400 bg-red-500/10 border border-red-500/20";
    case "HIGH":
      return "text-orange-400 bg-orange-500/10 border border-orange-500/20";
    case "MEDIUM":
      return "text-amber-400 bg-amber-500/10 border border-amber-500/20";
    case "LOW":
      return "text-blue-400 bg-blue-500/10 border border-blue-500/20";
  }
}

export default function AlertsView({ onNavigate }: AlertsViewProps) {
  const { user, isAdmin, isReadOnly, loading: authLoading } = useAuth();
  const userRole: "guest" | "viewer" | "analyst" | "admin" = !user ? "guest" : isAdmin ? "admin" : isReadOnly ? "viewer" : "analyst";
  const isSignedIn = userRole !== "guest";
  const canMutate = userRole === "analyst" || userRole === "admin";

  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [counts, setCounts] = useState<AlertCounts>(DEFAULT_COUNTS);
  const [loadingAlerts, setLoadingAlerts] = useState(true);
  const [refreshCooldown, setRefreshCooldown] = useState(false);

  // Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [sourceFilter, setSourceFilter] = useState<string>("ALL");

  // Selection & drawer
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [assigneeDraft, setAssigneeDraft] = useState("");
  const [severityDraft, setSeverityDraft] = useState<AlertSeverityLevel>("MEDIUM");
  const [resolutionReasonDraft, setResolutionReasonDraft] = useState("");
  const [evidenceTypeDraft, setEvidenceTypeDraft] = useState<EvidenceRefType>("URL");
  const [evidenceValueDraft, setEvidenceValueDraft] = useState("");
  const [evidenceNoteDraft, setEvidenceNoteDraft] = useState("");
  const [timelineCache, setTimelineCache] = useState<Record<string, IncidentTimelineEntry[]>>({});
  const [mutatingId, setMutatingId] = useState<string | null>(null);
  const [copiedJsonId, setCopiedJsonId] = useState<string | null>(null);
  const [confirmBulkAck, setConfirmBulkAck] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);

  // Integration settings
  const [integrations, setIntegrations] = useState<AlertIntegrationConfig | null>(null);
  const [discordInput, setDiscordInput] = useState("");
  const [slackInput, setSlackInput] = useState("");
  const [thresholdInput, setThresholdInput] = useState<string>("MEDIUM");
  const [clearDiscordPending, setClearDiscordPending] = useState(false);
  const [clearSlackPending, setClearSlackPending] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [testingChannel, setTestingChannel] = useState<"discord" | "slack" | null>(null);
  const [channelCooldownUntil, setChannelCooldownUntil] = useState<{ discord: number; slack: number }>({
    discord: 0,
    slack: 0,
  });
  const [notice, setNotice] = useState<{ type: "success" | "error"; text: string } | null>(null);
  const [deliveriesOpen, setDeliveriesOpen] = useState(false);
  const [pdfExporting, setPdfExporting] = useState(false);
  const [aiExplanations, setAiExplanations] = useState<Record<string, { text: string; source: string; model: string }>>({});
  const [explainingId, setExplainingId] = useState<string | null>(null);
  const [auditOpen, setAuditOpen] = useState(false);
  const [auditEntries, setAuditEntries] = useState<AuditLogEntryDto[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);

  const isVisibleRef = useRef(true);

  const showNotice = useCallback((type: "success" | "error", text: string) => {
    setNotice({ type, text });
  }, []);

  const syncIntegrationInputs = useCallback((cfg: AlertIntegrationConfig) => {
    setIntegrations(cfg);
    setThresholdInput(cfg.alertThreshold || "MEDIUM");
    setDiscordInput(cfg.discord?.configured ? cfg.discord.maskedUrl || "https://discord.com/api/webhooks/******…****" : "");
    setSlackInput(cfg.slack?.configured ? cfg.slack.maskedUrl || "https://hooks.slack.com/services/T***…***" : "");
    setClearDiscordPending(false);
    setClearSlackPending(false);
  }, []);

  const loadWorkspace = useCallback(
    async (bypassCache = false, signal?: AbortSignal) => {
      try {
        const res = await fetchAlertsWorkspace({ limit: 100, bypassCache }, signal);
        if (signal?.aborted) return;
        setAlerts(Array.isArray(res.alerts) ? res.alerts : []);
        if (res.counts) setCounts(res.counts);
      } catch (err: any) {
        if (!signal?.aborted && err?.name !== "AbortError") {
          // Keep existing cached state if transient cooldown hits
        }
      } finally {
        if (!signal?.aborted) setLoadingAlerts(false);
      }
    },
    []
  );

  const loadIntegrations = useCallback(
    async (bypassCache = false, signal?: AbortSignal) => {
      try {
        const cfg = await fetchAlertIntegrations(signal, bypassCache);
        if (!signal?.aborted && cfg) {
          syncIntegrationInputs(cfg);
        }
      } catch {
        // Non-blocking
      }
    },
    [syncIntegrationInputs]
  );

  // Initial load + reload when auth state changes
  useEffect(() => {
    if (authLoading) return;
    const controller = new AbortController();
    void loadWorkspace(false, controller.signal);
    void loadIntegrations(true, controller.signal);
    return () => controller.abort();
  }, [authLoading, user?.uid, loadWorkspace, loadIntegrations]);

  // Respect page visibility & >= 45s safe polling interval while view is active
  useEffect(() => {
    const onVisChange = () => {
      isVisibleRef.current = document.visibilityState === "visible";
    };
    document.addEventListener("visibilitychange", onVisChange);

    const timer = window.setInterval(() => {
      if (!isVisibleRef.current || apiClient.isInCooldown()) return;
      void loadWorkspace(false);
    }, 45_000);

    return () => {
      document.removeEventListener("visibilitychange", onVisChange);
      window.clearInterval(timer);
    };
  }, [loadWorkspace]);

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      const st = getEffectiveStatus(a);
      const sev = getNormalizedSeverity(a.severity);

      if (statusFilter === "UNACKNOWLEDGED" && st !== "NEW") return false;
      if (statusFilter !== "ALL" && statusFilter !== "UNACKNOWLEDGED" && st !== statusFilter) return false;
      if (severityFilter !== "ALL" && sev !== severityFilter) return false;
      if (sourceFilter !== "ALL" && a.source !== sourceFilter) return false;

      if (q) {
        const hay = [
          a.id,
          a.title,
          a.description || a.message,
          a.source,
          a.eventType,
          a.metadata?.cveId || "",
          a.metadata?.indicator || "",
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [alerts, searchQuery, statusFilter, severityFilter, sourceFilter]);

  const selectedAlert = useMemo(
    () => alerts.find((a) => a.id === selectedAlertId) || null,
    [alerts, selectedAlertId]
  );

  useEffect(() => {
    if (!selectedAlert) return;
    setAssigneeDraft(selectedAlert.assignee || user?.email || "");
    setSeverityDraft(getNormalizedSeverity(selectedAlert.severity));
    setResolutionReasonDraft(selectedAlert.resolutionReason || "");
    if (isSignedIn && (!selectedAlert.timeline || selectedAlert.timeline.length === 0)) {
      const controller = new AbortController();
      fetchAlertTimeline(selectedAlert.id, controller.signal)
        .then((entries) => {
          if (Array.isArray(entries)) {
            setTimelineCache((prev) => ({ ...prev, [selectedAlert.id]: entries }));
          }
        })
        .catch(() => {});
      return () => controller.abort();
    }
  }, [selectedAlert?.id, isSignedIn]);

  const visibleUnackIds = useMemo(
    () => filteredAlerts.filter((a) => getEffectiveStatus(a) === "NEW").map((a) => a.id),
    [filteredAlerts]
  );

  const handleManualRefresh = async () => {
    if (refreshCooldown) return;
    setRefreshCooldown(true);
    await Promise.all([loadWorkspace(true), loadIntegrations(true)]);
    window.setTimeout(() => setRefreshCooldown(false), 3000);
  };

  const applyAlertUpdate = (updated: SecurityAlert, updatedCounts?: AlertCounts) => {
    setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
    if (updated.timeline) {
      setTimelineCache((prev) => ({ ...prev, [updated.id]: updated.timeline! }));
    }
    if (updatedCounts) setCounts(updatedCounts);
    notifyScansUpdated();
  };

  const handleQuickAckToggle = async (e: React.MouseEvent, alert: SecurityAlert) => {
    e.stopPropagation();
    if (!canMutate) return;
    const currentStatus = getEffectiveStatus(alert);
    const nextStatus: AlertLifecycleStatus = currentStatus === "NEW" ? "ACKNOWLEDGED" : "NEW";
    setMutatingId(alert.id);
    try {
      const res = await updateAlertLifecycle(alert.id, { status: nextStatus });
      applyAlertUpdate(res.alert, res.counts);
    } catch (err: any) {
      if (nextStatus === "ACKNOWLEDGED") {
        try {
          const fallback = await acknowledgeAlert(alert.id);
          applyAlertUpdate(fallback);
          return;
        } catch (fallbackErr: any) {
          showNotice("error", fallbackErr?.message || "Failed to update alert status.");
          return;
        }
      }
      showNotice("error", err?.message || "Failed to update alert status.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleTransitionStatus = async (alertId: string, nextStatus: AlertLifecycleStatus) => {
    if (!canMutate) return;
    setMutatingId(alertId);
    try {
      const res = await updateAlertLifecycle(alertId, {
        status: nextStatus,
        resolutionReason: nextStatus === "RESOLVED" || nextStatus === "FALSE_POSITIVE" ? resolutionReasonDraft.trim() || undefined : undefined,
      });
      applyAlertUpdate(res.alert, res.counts);
    } catch (err: any) {
      showNotice("error", err?.message || "Status update failed.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleAssignAnalyst = async (alertId: string) => {
    const cleanAssignee = assigneeDraft.trim();
    if (!cleanAssignee || !canMutate) return;
    setMutatingId(alertId);
    try {
      const res = await assignAlertAnalyst(alertId, cleanAssignee);
      applyAlertUpdate(res.alert, res.counts);
      showNotice("success", `Assigned incident to ${cleanAssignee}.`);
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to assign analyst.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleUpdateSeverity = async (alertId: string, severity: AlertSeverityLevel) => {
    if (!canMutate) return;
    setMutatingId(alertId);
    try {
      const res = await updateAlertLifecycle(alertId, { severity });
      applyAlertUpdate(res.alert, res.counts);
      setSeverityDraft(severity);
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to update severity.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleAddEvidence = async (alertId: string) => {
    const cleanVal = evidenceValueDraft.trim();
    if (!cleanVal || !canMutate) return;
    setMutatingId(alertId);
    try {
      const res = await addAlertEvidence(alertId, {
        type: evidenceTypeDraft,
        value: cleanVal,
        note: evidenceNoteDraft.trim() || undefined,
      });
      applyAlertUpdate(res.alert, res.counts);
      setEvidenceValueDraft("");
      setEvidenceNoteDraft("");
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to attach evidence.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleAddNote = async (alertId: string) => {
    const clean = noteDraft.trim();
    if (!clean || !canMutate) return;
    setMutatingId(alertId);
    try {
      const res = await updateAlertLifecycle(alertId, { note: clean });
      applyAlertUpdate(res.alert, res.counts);
      setNoteDraft("");
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to save note.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleDeleteIncident = async (alertId: string) => {
    if (!isAdmin) return;
    setMutatingId(alertId);
    try {
      const res = await deleteAlertById(alertId);
      setAlerts((prev) => prev.filter((a) => a.id !== alertId));
      if (res.counts) setCounts(res.counts);
      if (selectedAlertId === alertId) setSelectedAlertId(null);
      notifyScansUpdated();
      showNotice("success", "Incident removed from queue.");
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to delete incident.");
    } finally {
      setMutatingId(null);
    }
  };

  const handleBulkAcknowledge = async () => {
    if (!canMutate || visibleUnackIds.length === 0) return;
    setBulkBusy(true);
    try {
      const res = await bulkAcknowledgeAlerts(visibleUnackIds);
      const ackSet = new Set(res.updatedIds);
      const nowIso = new Date().toISOString();
      setAlerts((prev) =>
        prev.map((a) =>
          ackSet.has(a.id)
            ? {
                ...a,
                status: "ACKNOWLEDGED",
                acknowledged: true,
                acknowledgedBy: user?.email || "Analyst",
                acknowledgedAt: nowIso,
              }
            : a
        )
      );
      if (res.counts) setCounts(res.counts);
      setConfirmBulkAck(false);
      notifyScansUpdated();
      showNotice("success", `Acknowledged ${res.updatedCount} incident(s).`);
    } catch (err: any) {
      showNotice("error", err?.message || "Bulk acknowledge failed.");
    } finally {
      setBulkBusy(false);
    }
  };

  const handleSaveSettings = async () => {
    if (!canMutate) {
      showNotice("error", "Analyst or Admin privileges are required to update webhook settings.");
      return;
    }

    if (!clearDiscordPending) {
      const dCheck = isValidClientWebhookUrl(discordInput, "discord");
      if (!dCheck.valid) {
        showNotice("error", dCheck.error || "Invalid Discord webhook URL.");
        return;
      }
    }
    if (!clearSlackPending) {
      const sCheck = isValidClientWebhookUrl(slackInput, "slack");
      if (!sCheck.valid) {
        showNotice("error", sCheck.error || "Invalid Slack webhook URL.");
        return;
      }
    }

    setSavingConfig(true);
    setNotice(null);
    try {
      const updated = await updateAlertIntegrations({
        alertThreshold: thresholdInput,
        discordWebhookUrl: clearDiscordPending ? undefined : discordInput.trim() || undefined,
        slackWebhookUrl: clearSlackPending ? undefined : slackInput.trim() || undefined,
        clearDiscord: clearDiscordPending,
        clearSlack: clearSlackPending,
      });
      syncIntegrationInputs(updated);
      showNotice("success", "Integration settings saved securely.");
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to save configuration.");
    } finally {
      setSavingConfig(false);
    }
  };

  const handleTestWebhook = async (channel: "discord" | "slack") => {
    if (!canMutate) {
      showNotice("error", "Analyst or Admin privileges are required to test webhook endpoints.");
      return;
    }
    const rawVal = channel === "discord" ? discordInput.trim() : slackInput.trim();
    const isPendingClear = channel === "discord" ? clearDiscordPending : clearSlackPending;
    if (isPendingClear || !rawVal) {
      showNotice("error", `Enter or save a valid ${channel} webhook URL first.`);
      return;
    }

    const clientCheck = isValidClientWebhookUrl(rawVal, channel);
    if (!clientCheck.valid) {
      showNotice("error", clientCheck.error || `Invalid ${channel} webhook URL.`);
      return;
    }

    if (Date.now() < channelCooldownUntil[channel]) {
      const sec = Math.ceil((channelCooldownUntil[channel] - Date.now()) / 1000);
      showNotice("error", `Please wait ${sec}s before testing ${channel} again.`);
      return;
    }

    setTestingChannel(channel);
    setNotice(null);
    try {
      const res = await testAlertIntegration(channel, rawVal);
      setChannelCooldownUntil((prev) => ({ ...prev, [channel]: Date.now() + 10_000 }));
      setIntegrations((prev) =>
        prev
          ? {
              ...prev,
              recentDeliveries: [res.delivery, ...(prev.recentDeliveries || [])].slice(0, 50),
            }
          : prev
      );
      showNotice("success", `${channel === "discord" ? "Discord" : "Slack"}: ${res.message}`);
    } catch (err: any) {
      showNotice("error", err?.message || `Failed to dispatch ${channel} test webhook.`);
      void loadIntegrations(true);
    } finally {
      setTestingChannel(null);
    }
  };

  const handleExportPdf = async () => {
    if (pdfExporting) return;
    setPdfExporting(true);
    try {
      const { downloadAlertsAuditPDF } = await import("../../utils/alertsPdfExport");
      const filename = await downloadAlertsAuditPDF({
        alerts: filteredAlerts,
        counts,
        integrations,
        activeFilters: {
          status: statusFilter,
          severity: severityFilter,
          source: sourceFilter,
          query: searchQuery.trim() || undefined,
        },
        exportedBy: user ? user.displayName || user.email || "Analyst" : "Guest Viewer",
        exportedRole: userRole,
      });
      showNotice("success", `Exported ${filename}`);
    } catch (err: any) {
      showNotice("error", err?.message || "Failed to generate PDF audit report.");
    } finally {
      setPdfExporting(false);
    }
  };

  const handleCopyJson = async (alert: SecurityAlert) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(alert, null, 2));
      setCopiedJsonId(alert.id);
      window.setTimeout(() => setCopiedJsonId(null), 2000);
    } catch {
      // Clipboard blocked fallback
    }
  };

  const availableSources = useMemo(() => {
    const set = new Set<string>(counts.sources || []);
    for (const a of alerts) {
      if (a.source) set.add(a.source);
    }
    return Array.from(set).sort();
  }, [counts.sources, alerts]);

  const unackTotal = counts.unacknowledged || alerts.filter((a) => getEffectiveStatus(a) === "NEW").length;

  const handleExplainAlert = async (alertId: string) => {
    setExplainingId(alertId);
    try {
      const res = await explainAlertWithAI(alertId);
      setAiExplanations((prev) => ({
        ...prev,
        [alertId]: { text: res.text, source: res.source, model: res.model },
      }));
    } catch (err: any) {
      showNotice("error", err?.message || "Unable to generate AI triage explanation.");
    } finally {
      setExplainingId(null);
    }
  };

  const handleToggleAuditLog = async () => {
    const next = !auditOpen;
    setAuditOpen(next);
    if (next && userRole !== "guest") {
      setAuditLoading(true);
      try {
        const res = await fetchAuditLogs({ limit: 50 });
        setAuditEntries(res?.entries || []);
      } catch (err: any) {
        showNotice("error", err?.message || "Unable to load persistent audit logs.");
      } finally {
        setAuditLoading(false);
      }
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Header Card */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-4 sm:p-6 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f]">
        <div>
          <h1 className="text-lg sm:text-xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center space-x-2">
            <Bell size={20} className="text-zinc-600 dark:text-zinc-400" />
            <span>SOC Alerting & Integrations</span>
          </h1>
          <p className="text-zinc-600 dark:text-zinc-400 text-xs sm:text-sm mt-1">
            Triage deduplicated security incidents, configure hardened webhook relays, and export compliance PDF audits.
          </p>
        </div>
        <button
          onClick={handleExportPdf}
          disabled={pdfExporting}
          className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-bold text-xs font-mono flex items-center space-x-1.5 cursor-pointer w-fit shrink-0 transition-colors"
        >
          <FileDown size={14} className={pdfExporting ? "animate-pulse" : ""} />
          <span>{pdfExporting ? "GENERATING PDF..." : "EXPORT PDF REPORT"}</span>
        </button>
      </div>

      {/* Main Two-Column Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Left: Live Incident Queue */}
        <div className="xl:col-span-2 space-y-4">
          <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-4">
            {/* Queue Header Row */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800/80 pb-3">
              <div className="flex items-center space-x-3">
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Live Incident Queue</h3>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase border ${
                    unackTotal > 0
                      ? "bg-red-500/15 text-red-400 border-red-500/30"
                      : "bg-zinc-900 text-zinc-400 border-zinc-800"
                  }`}
                >
                  {unackTotal} UNACKNOWLEDGED
                </span>
              </div>

              <div className="flex items-center space-x-2">
                {canMutate && visibleUnackIds.length > 0 && (
                  confirmBulkAck ? (
                    <div className="flex items-center space-x-1.5">
                      <button
                        onClick={handleBulkAcknowledge}
                        disabled={bulkBusy}
                        className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[10px] font-mono font-bold cursor-pointer"
                      >
                        {bulkBusy ? "Updating..." : `Confirm (${visibleUnackIds.length})`}
                      </button>
                      <button
                        onClick={() => setConfirmBulkAck(false)}
                        className="px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-[10px] font-mono cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      onClick={() => setConfirmBulkAck(true)}
                      className="flex items-center space-x-1 px-2.5 py-1 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 text-[10px] font-mono cursor-pointer transition-colors"
                    >
                      <CheckCheck size={12} className="text-emerald-400" />
                      <span>Acknowledge All Visible ({visibleUnackIds.length})</span>
                    </button>
                  )
                )}

                <button
                  onClick={handleManualRefresh}
                  disabled={refreshCooldown}
                  className="p-1.5 rounded bg-zinc-100 dark:bg-zinc-900 hover:bg-zinc-200 dark:hover:bg-zinc-800 border border-zinc-200 dark:border-zinc-800 text-zinc-400 hover:text-zinc-200 disabled:opacity-40 cursor-pointer transition-colors"
                  title="Refresh Queue"
                >
                  <RefreshCw size={13} className={refreshCooldown ? "animate-spin" : ""} />
                </button>
              </div>
            </div>

            {/* Search + Filters */}
            <div className="space-y-3">
              <div className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search title, CVE, IOC, IP, filename..."
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-zinc-50 dark:bg-[#080808] border border-zinc-200 dark:border-zinc-800 text-xs font-mono text-zinc-900 dark:text-zinc-200 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
                  />
                </div>
                <select
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value)}
                  className="px-3 py-2 rounded-lg bg-zinc-50 dark:bg-[#080808] border border-zinc-200 dark:border-zinc-800 text-xs font-mono text-zinc-700 dark:text-zinc-300 focus:outline-none focus:border-zinc-600"
                >
                  <option value="ALL">All Sources</option>
                  {availableSources.map((src) => (
                    <option key={src} value={src}>
                      {src}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { id: "ALL", label: `All (${alerts.length})` },
                    { id: "UNACKNOWLEDGED", label: `Unacknowledged (${unackTotal})` },
                    { id: "INVESTIGATING", label: "Investigating" },
                    { id: "RESOLVED", label: "Resolved" },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      onClick={() => setStatusFilter(tab.id)}
                      className={`px-2.5 py-1 rounded text-[10px] font-mono font-bold border transition-colors cursor-pointer ${
                        statusFilter === tab.id
                          ? "bg-zinc-100 text-zinc-950 border-zinc-100"
                          : "bg-zinc-950/60 text-zinc-400 border-zinc-800 hover:border-zinc-700 hover:text-zinc-200"
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((sev) => (
                    <button
                      key={sev}
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-2 py-1 rounded text-[10px] font-mono font-bold border transition-colors cursor-pointer ${
                        severityFilter === sev
                          ? "bg-zinc-800 text-white border-zinc-600"
                          : "bg-transparent text-zinc-500 border-zinc-800/80 hover:text-zinc-300"
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Alert Rows */}
            <div className="space-y-3">
              {loadingAlerts ? (
                <div className="text-center py-10 text-zinc-500 font-mono text-xs">
                  Loading incident queue...
                </div>
              ) : filteredAlerts.length === 0 ? (
                <div className="text-center py-10 text-zinc-500 font-mono text-xs border border-dashed border-zinc-800 rounded-lg">
                  No incidents matching the active filters.
                </div>
              ) : (
                filteredAlerts.map((alert) => {
                  const status = getEffectiveStatus(alert);
                  const sev = getNormalizedSeverity(alert.severity);
                  const isClosed = status === "RESOLVED" || status === "FALSE_POSITIVE";
                  const occ = alert.occurrenceCount ?? 1;

                  return (
                    <div
                      key={alert.id}
                      onClick={() => {
                        setSelectedAlertId(alert.id);
                        setNoteDraft("");
                      }}
                      className={`p-4 rounded-lg border transition-colors cursor-pointer ${
                        isClosed
                          ? "bg-zinc-50 dark:bg-[#090909] border-zinc-200 dark:border-zinc-900 opacity-75 hover:opacity-95"
                          : sev === "CRITICAL"
                          ? "bg-white dark:bg-[#111111] border-red-900/50 hover:border-red-700/70"
                          : sev === "HIGH"
                          ? "bg-white dark:bg-[#111111] border-orange-900/50 hover:border-orange-700/70"
                          : "bg-white dark:bg-[#111111] border-zinc-200 dark:border-zinc-800 hover:border-zinc-700"
                      }`}
                    >
                      <div className="flex flex-col sm:flex-row justify-between items-start gap-3">
                        <div className="flex min-w-0 flex-1">

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <h4
                                className={`text-sm font-bold leading-snug line-clamp-2 ${
                                  isClosed ? "text-zinc-400" : "text-zinc-800 dark:text-zinc-100"
                                }`}
                              >
                                {alert.title}
                              </h4>
                              {occ > 1 && (
                                <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-400 font-mono text-[10px] font-bold shrink-0">
                                  ×{occ}
                                </span>
                              )}
                            </div>

                            <p className="text-xs mt-1 font-mono text-zinc-500 dark:text-zinc-400 line-clamp-2 break-words">
                              {alert.description || alert.message}
                            </p>

                            <div className="flex flex-wrap items-center gap-2 mt-2.5 text-[10px] font-mono text-zinc-500">
                              <span>{new Date(alert.lastSeenAt || alert.timestamp || alert.createdAt).toLocaleString()}</span>
                              <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-400 uppercase">
                                {alert.source}
                              </span>
                              <span className={`px-1.5 py-0.5 rounded font-bold uppercase ${severityPillClasses(sev)}`}>
                                {sev}
                              </span>
                              <span className={`px-1.5 py-0.5 rounded font-bold uppercase border ${statusPillClasses(status)}`}>
                                {status.replace("_", " ")}
                              </span>
                              {alert.metadata?.cveId && (
                                <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-300">
                                  {alert.metadata.cveId}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>

                        {/* Quick row action */}
                        {canMutate && (
                          <div className="flex items-center space-x-2 shrink-0 self-end sm:self-center">
                            <button
                              onClick={(e) => handleQuickAckToggle(e, alert)}
                              disabled={mutatingId === alert.id}
                              className="flex items-center space-x-1 px-3 py-1.5 rounded bg-zinc-100 dark:bg-zinc-900 hover:bg-zinc-200 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 text-[10px] font-mono border border-zinc-200 dark:border-zinc-700 transition-colors cursor-pointer disabled:opacity-50"
                            >
                              <CheckCircle2 size={12} className={status === "NEW" ? "text-emerald-400" : "text-zinc-400"} />
                              <span>{status === "NEW" ? "ACKNOWLEDGE" : "REOPEN"}</span>
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>

        {/* Right: Hardened Integration Settings */}
        <div className="xl:col-span-1 space-y-4">
          <div className="p-5 rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] space-y-5">
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-2.5">
              <div className="flex items-center space-x-2">
                <Settings size={16} className="text-zinc-600 dark:text-zinc-400" />
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Integration Settings</h3>
              </div>
              {!isSignedIn && <Lock size={14} className="text-zinc-500" />}
            </div>

            <div className="space-y-4">
              {/* Discord */}
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-[10px] font-bold font-mono text-zinc-500 uppercase tracking-wider">
                    Discord Webhook URL
                  </label>
                  <div className="flex items-center space-x-2">
                    <span
                      className={`text-[10px] font-mono ${
                        integrations?.discord?.configured && !clearDiscordPending
                          ? "text-emerald-400"
                          : "text-zinc-500"
                      }`}
                    >
                      {clearDiscordPending
                        ? "Pending Removal"
                        : integrations?.discord?.configured
                        ? "Configured"
                        : "Not configured"}
                    </span>
                    {canMutate && integrations?.discord?.configured && !clearDiscordPending && (
                      <button
                        type="button"
                        onClick={() => {
                          setClearDiscordPending(true);
                          setDiscordInput("");
                        }}
                        className="text-[10px] font-mono text-red-400 hover:text-red-300 cursor-pointer"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </div>
                <div className="flex space-x-2">
                  <input
                    type="text"
                    value={discordInput}
                    disabled={!canMutate}
                    onChange={(e) => {
                      setClearDiscordPending(false);
                      setDiscordInput(e.target.value);
                    }}
                    placeholder={
                      !canMutate
                        ? "Analyst or Admin required"
                        : "https://discord.com/api/webhooks/..."
                    }
                    className="flex-1 min-w-0 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded px-3 py-2 text-xs text-zinc-800 dark:text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-500 transition-colors font-mono disabled:opacity-50"
                  />
                  <button
                    type="button"
                    onClick={() => handleTestWebhook("discord")}
                    disabled={!canMutate || testingChannel !== null || !discordInput.trim() || clearDiscordPending}
                    className="px-3 rounded bg-zinc-100 dark:bg-zinc-900 hover:bg-zinc-200 dark:hover:bg-zinc-800 border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 disabled:opacity-40 transition-colors cursor-pointer"
                    title="Send Test Discord Webhook"
                  >
                    <Send size={14} className={testingChannel === "discord" ? "animate-pulse text-emerald-400" : ""} />
                  </button>
                </div>
              </div>

              {/* Slack */}
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-[10px] font-bold font-mono text-zinc-500 uppercase tracking-wider">
                    Slack Webhook URL
                  </label>
                  <div className="flex items-center space-x-2">
                    <span
                      className={`text-[10px] font-mono ${
                        integrations?.slack?.configured && !clearSlackPending
                          ? "text-emerald-400"
                          : "text-zinc-500"
                      }`}
                    >
                      {clearSlackPending
                        ? "Pending Removal"
                        : integrations?.slack?.configured
                        ? "Configured"
                        : "Not configured"}
                    </span>
                    {canMutate && integrations?.slack?.configured && !clearSlackPending && (
                      <button
                        type="button"
                        onClick={() => {
                          setClearSlackPending(true);
                          setSlackInput("");
                        }}
                        className="text-[10px] font-mono text-red-400 hover:text-red-300 cursor-pointer"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </div>
                <div className="flex space-x-2">
                  <input
                    type="text"
                    value={slackInput}
                    disabled={!canMutate}
                    onChange={(e) => {
                      setClearSlackPending(false);
                      setSlackInput(e.target.value);
                    }}
                    placeholder={
                      !canMutate
                        ? "Analyst or Admin required"
                        : "https://hooks.slack.com/services/..."
                    }
                    className="flex-1 min-w-0 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded px-3 py-2 text-xs text-zinc-800 dark:text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-500 transition-colors font-mono disabled:opacity-50"
                  />
                  <button
                    type="button"
                    onClick={() => handleTestWebhook("slack")}
                    disabled={!canMutate || testingChannel !== null || !slackInput.trim() || clearSlackPending}
                    className="px-3 rounded bg-zinc-100 dark:bg-zinc-900 hover:bg-zinc-200 dark:hover:bg-zinc-800 border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 disabled:opacity-40 transition-colors cursor-pointer"
                    title="Send Test Slack Webhook"
                  >
                    <Send size={14} className={testingChannel === "slack" ? "animate-pulse text-emerald-400" : ""} />
                  </button>
                </div>
              </div>

              {/* Alert Threshold */}
              <div>
                <label className="block text-[10px] font-bold font-mono text-zinc-500 uppercase tracking-wider mb-1.5">
                  Alert Threshold
                </label>
                <select
                  value={thresholdInput}
                  disabled={!canMutate}
                  onChange={(e) => setThresholdInput(e.target.value)}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded px-3 py-2 text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-zinc-500 transition-colors font-mono disabled:opacity-50"
                >
                  <option value="LOW">LOW & Above</option>
                  <option value="MEDIUM">MEDIUM & Above</option>
                  <option value="HIGH">HIGH & Above</option>
                  <option value="CRITICAL">CRITICAL Only</option>
                </select>
              </div>

              {notice && (
                <div
                  className={`p-3 rounded text-[11px] font-mono border break-words ${
                    notice.type === "error"
                      ? "bg-red-950/30 border-red-900/50 text-red-400"
                      : "bg-emerald-950/30 border-emerald-900/50 text-emerald-400"
                  }`}
                >
                  {notice.text}
                </div>
              )}

              <button
                type="button"
                onClick={handleSaveSettings}
                disabled={!canMutate || savingConfig}
                className="w-full py-2.5 rounded bg-zinc-100 hover:bg-white disabled:opacity-40 text-zinc-950 font-bold text-xs transition-colors cursor-pointer"
              >
                {savingConfig ? "SAVING..." : canMutate ? "SAVE CONFIGURATION" : "READ-ONLY MODE"}
              </button>

              {/* Recent Deliveries Accordion */}
              {userRole !== "guest" && (
                <div className="pt-2 border-t border-zinc-800/80">
                  <button
                    type="button"
                    onClick={() => setDeliveriesOpen((v) => !v)}
                    className="w-full flex items-center justify-between text-[11px] font-mono text-zinc-400 hover:text-zinc-200 py-1 cursor-pointer"
                  >
                    <span>Recent Deliveries ({Math.min(5, integrations?.recentDeliveries?.length || 0)})</span>
                    {deliveriesOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </button>

                  {deliveriesOpen && (
                    <div className="mt-2 space-y-2">
                      {!integrations?.recentDeliveries || integrations.recentDeliveries.length === 0 ? (
                        <div className="text-[10px] font-mono text-zinc-600 py-2">
                          No webhook dispatches recorded in this session yet.
                        </div>
                      ) : (
                        integrations.recentDeliveries.slice(0, 5).map((d) => (
                          <div
                            key={d.id}
                            className="p-2 rounded bg-zinc-950 border border-zinc-800/80 text-[10px] font-mono space-y-1"
                          >
                            <div className="flex items-center justify-between">
                              <span className="uppercase font-bold text-zinc-300">
                                {d.channel} {d.isTest ? "(TEST)" : ""}
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded font-bold ${
                                  d.status === "SENT"
                                    ? "bg-emerald-500/15 text-emerald-400"
                                    : d.status === "FAILED" || d.status === "RATE_LIMITED"
                                    ? "bg-red-500/15 text-red-400"
                                    : "bg-zinc-800 text-zinc-400"
                                }`}
                              >
                                {d.status}
                                {d.httpStatus ? ` (${d.httpStatus})` : ""}
                              </span>
                            </div>
                            <div className="text-zinc-500 flex items-center justify-between gap-2">
                              <span className="truncate">{d.errorSummary || d.alertTitle}</span>
                              <span className="shrink-0">{new Date(d.sentAt).toLocaleTimeString()}</span>
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Incident Detail Drawer */}
      {selectedAlert && (
        <div
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex justify-end"
          onClick={() => setSelectedAlertId(null)}
        >
          <div
            className="w-full max-w-xl h-full bg-[#0a0a0b] border-l border-zinc-800 p-6 overflow-y-auto space-y-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-zinc-800 pb-4">
              <div className="space-y-2 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono">
                  <span className={`px-2 py-0.5 rounded font-bold uppercase ${severityPillClasses(getNormalizedSeverity(selectedAlert.severity))}`}>
                    {getNormalizedSeverity(selectedAlert.severity)}
                  </span>
                  <span className={`px-2 py-0.5 rounded font-bold uppercase border ${statusPillClasses(getEffectiveStatus(selectedAlert))}`}>
                    {getEffectiveStatus(selectedAlert).replace("_", " ")}
                  </span>
                  <span className="text-zinc-500">{selectedAlert.id}</span>
                </div>
                <h2 className="text-base font-bold text-zinc-100 leading-snug break-words">
                  {selectedAlert.title}
                </h2>
              </div>
              <button
                onClick={() => setSelectedAlertId(null)}
                className="p-1.5 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-white cursor-pointer shrink-0"
              >
                <X size={16} />
              </button>
            </div>

            {/* Description */}
            <div className="p-3.5 rounded-lg bg-[#111112] border border-zinc-800/80 space-y-1.5">
              <div className="text-[10px] font-mono uppercase text-zinc-500 font-bold">Description</div>
              <p className="text-xs font-mono text-zinc-300 leading-relaxed break-words">
                {selectedAlert.description || selectedAlert.message}
              </p>
            </div>

            {/* AI Triage Explanation */}
            <div className="p-3.5 rounded-lg bg-[#111112] border border-zinc-800/80 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center space-x-1.5 text-[10px] font-mono uppercase text-emerald-400 font-bold">
                  <Sparkles size={12} />
                  <span>AI Triage Brief</span>
                </div>
                {canMutate && (
                  <button
                    type="button"
                    onClick={() => void handleExplainAlert(selectedAlert.id)}
                    disabled={explainingId === selectedAlert.id}
                    className="px-2.5 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 text-emerald-300 text-[10px] font-mono font-bold cursor-pointer disabled:opacity-50"
                  >
                    {explainingId === selectedAlert.id
                      ? "Analyzing..."
                      : aiExplanations[selectedAlert.id]
                      ? "Regenerate"
                      : "Explain with AI"}
                  </button>
                )}
              </div>
              {aiExplanations[selectedAlert.id] ? (
                <div className="space-y-1">
                  <p className="text-xs font-mono text-zinc-200 leading-relaxed break-words">
                    {aiExplanations[selectedAlert.id].text}
                  </p>
                  <div className="text-[10px] font-mono text-zinc-500">
                    Source: {aiExplanations[selectedAlert.id].source === "GEMINI"
                      ? `Gemini (${aiExplanations[selectedAlert.id].model})`
                      : "Deterministic fallback"}
                  </div>
                </div>
              ) : (
                <p className="text-[11px] font-mono text-zinc-500">
                  {userRole === "guest"
                    ? "Sign in to generate Gemini AI incident triage and remediation briefs."
                    : "Click Explain with AI to generate an analyst triage brief and containment steps."}
                </p>
              )}
            </div>

            {/* Metadata Grid */}
            <div className="grid grid-cols-2 gap-3 text-xs font-mono">
              <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                <div className="text-[10px] text-zinc-500 uppercase">Source Module</div>
                <div className="text-zinc-200 mt-1 break-all">{selectedAlert.source}</div>
              </div>
              <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                <div className="text-[10px] text-zinc-500 uppercase">Occurrences</div>
                <div className="text-zinc-200 mt-1">{selectedAlert.occurrenceCount ?? 1}</div>
              </div>
              <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                <div className="text-[10px] text-zinc-500 uppercase flex items-center space-x-1">
                  <Clock size={11} />
                  <span>Detected (Local)</span>
                </div>
                <div className="text-zinc-200 mt-1">
                  {new Date(selectedAlert.createdAt).toLocaleString()}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                <div className="text-[10px] text-zinc-500 uppercase">Detected (UTC)</div>
                <div className="text-zinc-200 mt-1">
                  {new Date(selectedAlert.createdAt).toISOString().replace("T", " ").slice(0, 19)} UTC
                </div>
              </div>
              {selectedAlert.metadata?.cveId && (
                <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                  <div className="text-[10px] text-zinc-500 uppercase">CVE ID</div>
                  <div className="text-amber-400 mt-1 font-bold">{selectedAlert.metadata.cveId}</div>
                </div>
              )}
              {selectedAlert.metadata?.indicator && (
                <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                  <div className="text-[10px] text-zinc-500 uppercase">Indicator (IOC)</div>
                  <div className="text-zinc-200 mt-1 break-all">{selectedAlert.metadata.indicator}</div>
                </div>
              )}
              <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                <div className="text-[10px] text-zinc-500 uppercase">Webhook Status</div>
                <div className="text-zinc-200 mt-1 uppercase">{selectedAlert.webhookStatus}</div>
              </div>
              <div className="p-3 rounded-lg bg-[#111112] border border-zinc-800/80">
                <div className="text-[10px] text-zinc-500 uppercase">Fingerprint</div>
                <div className="text-zinc-400 mt-1">{selectedAlert.fingerprint || "-"}</div>
              </div>
            </div>

            {/* Deep Link & Copy JSON */}
            <div className="flex flex-wrap gap-2">
              {onNavigate && selectedAlert.metadata?.routeTarget && (
                <button
                  onClick={() => {
                    onNavigate(
                      selectedAlert.metadata?.routeTarget || "threatIntel",
                      selectedAlert.metadata?.cveId || selectedAlert.metadata?.indicator
                    );
                    setSelectedAlertId(null);
                  }}
                  className="flex items-center space-x-1.5 px-3 py-2 rounded bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/40 text-emerald-400 text-xs font-mono font-bold cursor-pointer"
                >
                  <ExternalLink size={13} />
                  <span>Open in Module</span>
                </button>
              )}

              <button
                onClick={() => handleCopyJson(selectedAlert)}
                className="flex items-center space-x-1.5 px-3 py-2 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-zinc-200 text-xs font-mono cursor-pointer"
              >
                {copiedJsonId === selectedAlert.id ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                <span>{copiedJsonId === selectedAlert.id ? "Copied JSON" : "Copy JSON"}</span>
              </button>

              {isAdmin && (
                <button
                  onClick={() => handleDeleteIncident(selectedAlert.id)}
                  disabled={mutatingId === selectedAlert.id}
                  className="flex items-center space-x-1.5 px-3 py-2 rounded bg-red-950/40 hover:bg-red-900/50 border border-red-800/60 text-red-400 text-xs font-mono cursor-pointer ml-auto"
                >
                  <Trash2 size={13} />
                  <span>Delete</span>
                </button>
              )}
            </div>

            {/* Analyst Assignment, Severity & Resolution Controls */}
            <div className="space-y-3 border-t border-zinc-800 pt-4">
              <div className="flex items-center justify-between">
                <div className="text-[10px] font-mono uppercase text-zinc-500 font-bold flex items-center gap-1.5">
                  <UserCheck size={12} />
                  <span>SOC Ownership & Triage Status</span>
                </div>
                {selectedAlert.assignee && (
                  <span className="text-[10px] font-mono text-emerald-400">
                    Assigned: {selectedAlert.assignee}
                  </span>
                )}
              </div>

              {!canMutate ? (
                <div className="p-2.5 rounded bg-zinc-950 border border-zinc-800 text-[11px] font-mono text-zinc-500 flex items-center space-x-2">
                  <Lock size={12} />
                  <span>{userRole === "viewer" ? "Read-only Security Viewer role cannot modify incidents." : "Sign in as Analyst or Admin to triage incidents."}</span>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={assigneeDraft}
                      onChange={(e) => setAssigneeDraft(e.target.value)}
                      placeholder="Analyst email (e.g., soc.lead@company.com)"
                      className="flex-1 bg-[#111112] border border-zinc-800 rounded px-3 py-1.5 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
                    />
                    <button
                      type="button"
                      onClick={() => void handleAssignAnalyst(selectedAlert.id)}
                      disabled={!assigneeDraft.trim() || mutatingId === selectedAlert.id}
                      className="px-3 py-1.5 rounded bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/30 text-blue-300 text-[11px] font-mono font-bold cursor-pointer disabled:opacity-45"
                    >
                      {selectedAlert.assignee ? "Reassign" : "Assign"}
                    </button>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <select
                      aria-label="Incident Severity"
                      value={severityDraft}
                      disabled={mutatingId === selectedAlert.id}
                      onChange={(e) => void handleUpdateSeverity(selectedAlert.id, e.target.value as AlertSeverityLevel)}
                      className="bg-[#111112] border border-zinc-800 rounded px-3 py-1.5 text-xs font-mono text-zinc-200"
                    >
                      <option value="LOW">Severity: LOW</option>
                      <option value="MEDIUM">Severity: MEDIUM</option>
                      <option value="HIGH">Severity: HIGH</option>
                      <option value="CRITICAL">Severity: CRITICAL</option>
                    </select>
                    <input
                      type="text"
                      value={resolutionReasonDraft}
                      onChange={(e) => setResolutionReasonDraft(e.target.value)}
                      placeholder="Resolution reason (when closing)..."
                      className="bg-[#111112] border border-zinc-800 rounded px-3 py-1.5 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
                    />
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {(
                      [
                        { status: "ACKNOWLEDGED", label: "Acknowledge" },
                        { status: "INVESTIGATING", label: "Investigate" },
                        { status: "RESOLVED", label: "Resolve" },
                        { status: "FALSE_POSITIVE", label: "Mark False Positive" },
                        { status: "NEW", label: "Reopen" },
                      ] as const
                    ).map((btn) => {
                      const active = getEffectiveStatus(selectedAlert) === btn.status;
                      return (
                        <button
                          key={btn.status}
                          disabled={active || mutatingId === selectedAlert.id}
                          onClick={() => handleTransitionStatus(selectedAlert.id, btn.status)}
                          className={`px-3 py-1.5 rounded text-[11px] font-mono border transition-colors cursor-pointer disabled:opacity-40 ${
                            active
                              ? "bg-zinc-100 text-zinc-950 border-zinc-100 font-bold"
                              : "bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border-zinc-700"
                          }`}
                        >
                          {btn.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {/* Evidence References */}
            <div className="space-y-3 border-t border-zinc-800 pt-4">
              <div className="flex items-center space-x-1.5 text-[10px] font-mono uppercase text-zinc-500 font-bold">
                <Paperclip size={12} />
                <span>Evidence References ({selectedAlert.evidenceRefs?.length || 0})</span>
              </div>
              {selectedAlert.evidenceRefs && selectedAlert.evidenceRefs.length > 0 && (
                <div className="space-y-1.5 max-h-36 overflow-y-auto">
                  {selectedAlert.evidenceRefs.map((ev) => (
                    <div key={ev.id} className="p-2 rounded bg-[#111112] border border-zinc-800 text-[11px] font-mono">
                      <div className="flex items-center justify-between text-[10px] text-zinc-500">
                        <span className="text-emerald-400 font-bold">{ev.type}</span>
                        <span>{ev.addedBy} · {new Date(ev.addedAt).toLocaleTimeString()}</span>
                      </div>
                      <div className="text-zinc-200 break-all mt-0.5">{ev.value}</div>
                      {ev.note && <div className="text-zinc-400 text-[10px] mt-0.5">{ev.note}</div>}
                    </div>
                  ))}
                </div>
              )}
              {canMutate && (
                <div className="flex flex-col sm:flex-row gap-2">
                  <select
                    aria-label="Evidence Type"
                    value={evidenceTypeDraft}
                    onChange={(e) => setEvidenceTypeDraft(e.target.value as EvidenceRefType)}
                    className="bg-[#111112] border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200"
                  >
                    <option value="URL">URL</option>
                    <option value="HASH">HASH</option>
                    <option value="DOMAIN">DOMAIN</option>
                    <option value="IP">IP</option>
                    <option value="LOG">LOG</option>
                    <option value="TICKET">TICKET</option>
                    <option value="OTHER">OTHER</option>
                  </select>
                  <input
                    type="text"
                    value={evidenceValueDraft}
                    onChange={(e) => setEvidenceValueDraft(e.target.value)}
                    placeholder="Evidence value (hash, URL, IP, ticket)..."
                    className="flex-1 bg-[#111112] border border-zinc-800 rounded px-3 py-1.5 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
                  />
                  <button
                    type="button"
                    onClick={() => void handleAddEvidence(selectedAlert.id)}
                    disabled={!evidenceValueDraft.trim() || mutatingId === selectedAlert.id}
                    className="px-3 py-1.5 rounded bg-zinc-100 hover:bg-white disabled:opacity-40 text-zinc-950 font-bold text-xs font-mono cursor-pointer"
                  >
                    Attach
                  </button>
                </div>
              )}
            </div>

            {/* Analyst Notes */}
            <div className="space-y-3 border-t border-zinc-800 pt-4">
              <div className="flex items-center space-x-1.5 text-[10px] font-mono uppercase text-zinc-500 font-bold">
                <MessageSquare size={12} />
                <span>Analyst Notes ({selectedAlert.notes?.length || 0})</span>
              </div>

              {selectedAlert.notes && selectedAlert.notes.length > 0 && (
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {selectedAlert.notes.map((n) => (
                    <div key={n.id} className="p-2.5 rounded bg-[#111112] border border-zinc-800 text-xs font-mono space-y-1">
                      <div className="flex items-center justify-between text-[10px] text-zinc-500">
                        <span className="text-zinc-300 font-bold">{n.author}</span>
                        <span>{new Date(n.createdAt).toLocaleString()}</span>
                      </div>
                      <p className="text-zinc-300 break-words">{n.text}</p>
                    </div>
                  ))}
                </div>
              )}

              {canMutate && (
                <div className="flex space-x-2">
                  <input
                    type="text"
                    value={noteDraft}
                    maxLength={1000}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Add triage observation or remediation note..."
                    className="flex-1 bg-[#111112] border border-zinc-800 rounded px-3 py-2 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
                  />
                  <button
                    type="button"
                    onClick={() => handleAddNote(selectedAlert.id)}
                    disabled={!noteDraft.trim() || mutatingId === selectedAlert.id}
                    className="px-3 py-2 rounded bg-zinc-100 hover:bg-white disabled:opacity-40 text-zinc-950 font-bold text-xs font-mono cursor-pointer"
                  >
                    Add Note
                  </button>
                </div>
              )}
            </div>

            {/* Chronological SOC Investigation Timeline */}
            <div className="space-y-3 border-t border-zinc-800 pt-4">
              <div className="flex items-center space-x-1.5 text-[10px] font-mono uppercase text-zinc-500 font-bold">
                <History size={12} />
                <span>Investigation Timeline ({(timelineCache[selectedAlert.id] || selectedAlert.timeline || []).length})</span>
              </div>
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {(timelineCache[selectedAlert.id] || selectedAlert.timeline || []).length === 0 ? (
                  <div className="text-[11px] font-mono text-zinc-500">No timeline entries recorded yet.</div>
                ) : (
                  (timelineCache[selectedAlert.id] || selectedAlert.timeline || []).map((entry) => (
                    <div key={entry.id} className="p-2.5 rounded bg-[#111112] border border-zinc-800/80 text-[11px] font-mono space-y-0.5">
                      <div className="flex items-center justify-between text-[10px] text-zinc-500">
                        <span className="text-emerald-400 font-bold">{entry.eventType}</span>
                        <span>{new Date(entry.timestamp).toLocaleString()}</span>
                      </div>
                      <div className="text-zinc-200 break-words">{entry.summary}</div>
                      <div className="text-[10px] text-zinc-500">{entry.actor} ({entry.actorRole})</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Persistent Audit Log Panel */}
      {userRole !== "guest" && (
        <div className="rounded-xl bg-white dark:bg-[#0c0c0c] border border-zinc-200 dark:border-[#1f1f1f] overflow-hidden">
          <button
            type="button"
            onClick={() => void handleToggleAuditLog()}
            className="w-full px-5 py-3.5 flex items-center justify-between text-left cursor-pointer hover:bg-zinc-50 dark:hover:bg-[#141416] transition-colors"
          >
            <div className="flex items-center space-x-2 text-xs font-mono font-bold text-zinc-900 dark:text-zinc-100 uppercase tracking-wider">
              <ScrollText size={14} className="text-emerald-500" />
              <span>Persistent Compliance Audit Log</span>
            </div>
            {auditOpen ? <ChevronUp size={15} className="text-zinc-500" /> : <ChevronDown size={15} className="text-zinc-500" />}
          </button>
          {auditOpen && (
            <div className="border-t border-zinc-200 dark:border-[#1f1f1f] p-4 max-h-72 overflow-y-auto space-y-2">
              {auditLoading ? (
                <div className="text-xs font-mono text-zinc-500">Loading audit log entries...</div>
              ) : auditEntries.length === 0 ? (
                <div className="text-xs font-mono text-zinc-500">No audit entries recorded yet.</div>
              ) : (
                auditEntries.map((entry) => (
                  <div
                    key={entry.id}
                    className="p-2.5 rounded-lg bg-zinc-50 dark:bg-[#111112] border border-zinc-200 dark:border-zinc-800/80 text-xs font-mono flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-zinc-200 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 font-bold">
                          {entry.service}
                        </span>
                        <span className="font-bold text-zinc-900 dark:text-zinc-100">{entry.action}</span>
                        <span className="text-[10px] text-zinc-500">{entry.actor}</span>
                      </div>
                      <p className="text-[11px] text-zinc-600 dark:text-zinc-400 mt-0.5 break-words">{entry.summary}</p>
                    </div>
                    <span className="text-[10px] text-zinc-500 shrink-0">
                      {new Date(entry.timestamp).toLocaleString()}
                    </span>
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
