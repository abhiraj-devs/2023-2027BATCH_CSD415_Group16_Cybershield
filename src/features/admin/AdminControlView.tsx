import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  HardDrive,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  ScrollText,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
  Users,
  UserX,
  X,
} from "lucide-react";
import { useAuth } from "../../context/AuthContext";
import {
  applyAdminBackupRestore,
  AuditLogEntryDto,
  createAdminBackup,
  deleteAdminBackup,
  downloadAdminAuditExport,
  downloadAdminBackupZip,
  fetchAdminAudit,
  fetchAdminOverview,
  inspectAdminBackup,
  preAssignRbacUser,
  previewAdminBackupRestore,
  probeAdminHealth,
  updateRbacUserAccess,
  verifyAdminBackup,
} from "../../services/api";
import type {
  BackupManifest,
  BackupRestorePreview,
  BackupVerificationResult,
  ManagedUserRecord,
  RbacRole,
  RecordedRequestError,
  ServiceHealthStatus,
  SystemHealthSnapshot,
} from "../../types";

type AuditTab = "all" | "audit" | "errors" | "rbac";
type TimeWindow = "15m" | "1h" | "24h" | "7d" | "all";

const PROBEABLE_SERVICES = new Set([
  "firebase_auth",
  "cloud_firestore",
  "gemini_api",
  "virustotal_api",
  "malware_bazaar_feed",
  "phishguard_api",
  "email_render_api",
  "python_ml_runtime",
]);

function statusTone(status: ServiceHealthStatus | "OPERATIONAL" | "DEGRADED" | "DOWN"): string {
  switch (status) {
    case "OPERATIONAL":
      return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
    case "CONFIGURED":
      return "bg-blue-500/10 text-blue-400 border-blue-500/30";
    case "DEGRADED":
      return "bg-amber-500/10 text-amber-400 border-amber-500/30";
    case "DOWN":
      return "bg-rose-500/10 text-rose-400 border-rose-500/30";
    case "UNCONFIGURED":
    default:
      return "bg-zinc-800 text-zinc-400 border-zinc-700";
  }
}

function severityTone(sev: string): string {
  switch (sev) {
    case "CRITICAL":
      return "bg-rose-500/15 text-rose-400 border-rose-500/40";
    case "HIGH":
      return "bg-orange-500/15 text-orange-400 border-orange-500/40";
    case "MEDIUM":
      return "bg-amber-500/15 text-amber-400 border-amber-500/40";
    case "LOW":
      return "bg-blue-500/15 text-blue-400 border-blue-500/40";
    default:
      return "bg-zinc-800 text-zinc-300 border-zinc-700";
  }
}

function formatUptime(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

export default function AdminControlView() {
  const { isAdmin, rbacRole, user, refreshRole } = useAuth();
  const [health, setHealth] = useState<SystemHealthSnapshot | null>(null);
  const [users, setUsers] = useState<ManagedUserRecord[]>([]);
  const [backups, setBackups] = useState<BackupManifest[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntryDto[]>([]);
  const [requestErrors, setRequestErrors] = useState<RecordedRequestError[]>([]);
  const [auditCursor, setAuditCursor] = useState<number | null>(null);
  const [auditTotal, setAuditTotal] = useState<number>(0);

  const [verifyMap, setVerifyMap] = useState<Record<string, BackupVerificationResult>>({});
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [expandedFeeds, setExpandedFeeds] = useState(false);

  // RBAC filters & modals
  const [rbacSearch, setRbacSearch] = useState("");
  const [rbacRoleFilter, setRbacRoleFilter] = useState<string>("ALL");
  const [rbacStatusFilter, setRbacStatusFilter] = useState<string>("ALL");
  const [showPermMatrix, setShowPermMatrix] = useState(false);
  const [showAddUserModal, setShowAddUserModal] = useState(false);
  const [newUserEmail, setNewUserEmail] = useState("");
  const [newUserName, setNewUserName] = useState("");
  const [newUserRole, setNewUserRole] = useState<Exclude<RbacRole, "GUEST">>("SOC_ANALYST");
  const [newUserReason, setNewUserReason] = useState("");

  const [pendingRbacEdit, setPendingRbacEdit] = useState<{
    user: ManagedUserRecord;
    nextRole?: Exclude<RbacRole, "GUEST">;
    nextStatus?: "ACTIVE" | "SUSPENDED";
  } | null>(null);
  const [rbacReason, setRbacReason] = useState("");

  // Backup modals
  const [inspectedBackup, setInspectedBackup] = useState<{
    manifest: BackupManifest;
    verification: BackupVerificationResult;
  } | null>(null);
  const [restorePreview, setRestorePreview] = useState<BackupRestorePreview | null>(null);
  const [restoreConfirmInput, setRestoreConfirmInput] = useState("");
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);

  // Audit & Errors workbench
  const [auditTab, setAuditTab] = useState<AuditTab>("all");
  const [auditSearch, setAuditSearch] = useState("");
  const [auditSeverity, setAuditSeverity] = useState("ALL");
  const [auditWindow, setAuditWindow] = useState<TimeWindow>("all");
  const [auditLoading, setAuditLoading] = useState(false);
  const [selectedDetail, setSelectedDetail] = useState<
    | { kind: "audit"; item: AuditLogEntryDto }
    | { kind: "error"; item: RecordedRequestError }
    | null
  >(null);

  const refreshLockRef = useRef(false);
  const lastRefreshAtRef = useRef(0);
  const auditRef = useRef<HTMLDivElement | null>(null);

  const loadOverview = useCallback(
    async (signal?: AbortSignal, bypassCache = false) => {
      if (bypassCache) {
        if (refreshLockRef.current) return;
        const elapsed = Date.now() - lastRefreshAtRef.current;
        if (elapsed < 3000) {
          setNotice({
            type: "err",
            text: `Refresh cooling down — wait ${Math.ceil((3000 - elapsed) / 1000)}s.`,
          });
          return;
        }
      }
      refreshLockRef.current = true;
      setLoading(true);
      try {
        const overview = await fetchAdminOverview(signal, bypassCache);
        if (signal?.aborted) return;
        setHealth(overview.health);
        setUsers(overview.rbac.users || []);
        setBackups(overview.backups || []);
        setAuditLogs(overview.audit.entries || []);
        setAuditCursor(overview.audit.nextCursor ?? null);
        setAuditTotal(overview.audit.total ?? 0);
        setRequestErrors(overview.requestErrors.entries || []);
        lastRefreshAtRef.current = Date.now();
      } catch (err: any) {
        if (!signal?.aborted && !err?.isAborted) {
          setNotice({ type: "err", text: err?.message || "Failed to load administrative overview." });
        }
      } finally {
        refreshLockRef.current = false;
        if (!signal?.aborted) setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    void loadOverview(controller.signal, false);
    return () => controller.abort();
  }, [isAdmin, loadOverview]);

  const queryAuditTab = useCallback(
    async (opts?: { append?: boolean; tab?: AuditTab; cursor?: number }) => {
      const targetTab = opts?.tab ?? auditTab;
      setAuditLoading(true);
      try {
        const res = await fetchAdminAudit({
          tab: targetTab,
          q: auditSearch,
          severity: auditSeverity,
          window: auditWindow,
          limit: 25,
          cursor: opts?.cursor ?? 0,
        });
        if (targetTab === "errors") {
          setRequestErrors((prev) =>
            opts?.append ? [...prev, ...(res.errors || [])] : res.errors || []
          );
        } else {
          setAuditLogs((prev) =>
            opts?.append ? [...prev, ...(res.entries || [])] : res.entries || []
          );
          if (res.errors && !opts?.append) {
            setRequestErrors(res.errors);
          }
        }
        setAuditCursor(res.nextCursor ?? null);
        setAuditTotal(res.total ?? 0);
      } catch (err: any) {
        setNotice({ type: "err", text: err?.message || "Failed to filter audit logs." });
      } finally {
        setAuditLoading(false);
      }
    },
    [auditSearch, auditSeverity, auditTab, auditWindow]
  );

  const handleProbe = async (target = "all") => {
    setBusyAction(`probe:${target}`);
    setNotice(null);
    try {
      const updated = await probeAdminHealth(target);
      setHealth(updated);
      setNotice({
        type: "ok",
        text: `Live dependency probe completed (${target === "all" ? "all targets" : target} · overall ${updated.overallStatus}).`,
      });
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Dependency probe failed." });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePreAssignUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyAction("rbac:add");
    setNotice(null);
    try {
      const created = await preAssignRbacUser({
        email: newUserEmail,
        displayName: newUserName || undefined,
        role: newUserRole,
        reason: newUserReason || undefined,
      });
      setUsers((prev) => [created, ...prev]);
      setShowAddUserModal(false);
      setNewUserEmail("");
      setNewUserName("");
      setNewUserReason("");
      setNotice({
        type: "ok",
        text: `Pre-assigned ${created.email} as ${created.role} (awaiting first Firebase sign-in).`,
      });
      void queryAuditTab();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Failed to pre-assign user." });
    } finally {
      setBusyAction(null);
    }
  };

  const confirmRbacUpdate = async () => {
    if (!pendingRbacEdit) return;
    const targetId = pendingRbacEdit.user.uid || pendingRbacEdit.user.email;
    setBusyAction(`rbac:edit:${targetId}`);
    setNotice(null);
    try {
      const updated = await updateRbacUserAccess(targetId, {
        role: pendingRbacEdit.nextRole,
        status: pendingRbacEdit.nextStatus,
        reason: rbacReason || undefined,
      });
      setUsers((prev) =>
        prev.map((u) => (u.email === updated.email ? updated : u))
      );
      await refreshRole();
      setPendingRbacEdit(null);
      setRbacReason("");
      setNotice({
        type: "ok",
        text: `Updated ${updated.email}: role=${updated.role}, status=${updated.status || "ACTIVE"}.`,
      });
      void queryAuditTab();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "RBAC governance update rejected." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateBackup = async () => {
    setBusyAction("backup:create");
    setNotice(null);
    try {
      const manifest = await createAdminBackup();
      setBackups((prev) => [manifest, ...prev]);
      setNotice({
        type: "ok",
        text: `Snapshot ${manifest.backupId} sealed (${manifest.fileCount} files, secrets excluded).`,
      });
      void queryAuditTab();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Backup snapshot failed." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleVerifyBackup = async (backupId: string) => {
    setBusyAction(`backup:verify:${backupId}`);
    setNotice(null);
    try {
      const res = await verifyAdminBackup(backupId);
      setVerifyMap((prev) => ({ ...prev, [backupId]: res }));
      setNotice({
        type: res.valid ? "ok" : "err",
        text: res.valid
          ? `Backup ${backupId} SHA-256 verified (${res.verifiedFiles.length} files clean).`
          : `Integrity TAMPER alert on ${backupId}: mismatched=[${res.mismatchedFiles.join(",")}], missing=[${res.missingFiles.join(",")}], unexpected=[${(res.unexpectedFiles || []).join(",")}].`,
      });
      if (!res.valid) void queryAuditTab();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Verification failed." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleInspectBackup = async (backupId: string) => {
    setBusyAction(`backup:inspect:${backupId}`);
    try {
      const detail = await inspectAdminBackup(backupId);
      setInspectedBackup(detail);
      setVerifyMap((prev) => ({ ...prev, [backupId]: detail.verification }));
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Failed to inspect backup." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleDownloadBackup = async (backupId: string) => {
    setBusyAction(`backup:download:${backupId}`);
    try {
      const res = await downloadAdminBackupZip(backupId);
      setNotice({ type: "ok", text: `Downloaded ${res.filename} (secret-scrubbed archive).` });
      void queryAuditTab();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Download failed." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleStartRestore = async (backupId: string) => {
    setBusyAction(`backup:preview:${backupId}`);
    setNotice(null);
    try {
      const preview = await previewAdminBackupRestore(backupId);
      setRestoreConfirmInput("");
      setRestorePreview(preview);
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Cannot preview restore for this backup." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmRestore = async () => {
    if (!restorePreview) return;
    setBusyAction("backup:restore");
    setNotice(null);
    try {
      const res = await applyAdminBackupRestore(restorePreview.backupId, restoreConfirmInput);
      setRestorePreview(null);
      setNotice({
        type: "ok",
        text: `Restored ${res.restoredBackupId} (${res.restoredFiles.length} files). Safety snapshot ${res.preRestoreBackupId} created.`,
      });
      await loadOverview(undefined, true);
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Restore failed." });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTargetId) return;
    setBusyAction(`backup:delete:${deleteTargetId}`);
    try {
      await deleteAdminBackup(deleteTargetId);
      setBackups((prev) => prev.filter((b) => b.backupId !== deleteTargetId));
      setDeleteTargetId(null);
      setNotice({ type: "ok", text: `Deleted snapshot ${deleteTargetId}.` });
      void queryAuditTab();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Delete failed." });
    } finally {
      setBusyAction(null);
    }
  };

  const filteredUsers = useMemo(() => {
    const q = rbacSearch.trim().toLowerCase();
    return users.filter((u) => {
      if (rbacRoleFilter !== "ALL" && u.role !== rbacRoleFilter) return false;
      if (rbacStatusFilter !== "ALL" && (u.status || "ACTIVE") !== rbacStatusFilter) return false;
      if (q) {
        const hay = `${u.email} ${u.displayName} ${u.uid || ""} ${u.role}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [users, rbacRoleFilter, rbacStatusFilter, rbacSearch]);

  const jumpToErrorsTab = () => {
    setAuditTab("errors");
    void queryAuditTab({ tab: "errors" });
    auditRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const copyText = (val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setNotice({ type: "ok", text: `Copied ${val} to clipboard.` });
  };

  if (!isAdmin) {
    return (
      <div className="p-8 rounded-xl bg-[#0f0f10] border border-rose-900/50 text-center space-y-3">
        <div className="w-12 h-12 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-400 flex items-center justify-center mx-auto">
          <Lock size={22} />
        </div>
        <h2 className="text-lg font-bold font-mono text-zinc-100">Administrator Clearance Required</h2>
        <p className="text-xs font-mono text-zinc-400 max-w-md mx-auto">
          System Health administration, RBAC user governance, and SHA-256 recovery controls are restricted to ADMIN users. Current role: {rbacRole}.
        </p>
      </div>
    );
  }

  const threatFeedService = health?.services.find((s) => s.id === "threat_intel_feeds");
  const threatFeedBreakdown: Array<{
    id: string;
    name: string;
    mode: string;
    status: string;
    lastRun: string | null;
    ingestedCount: number;
    totalIngested: number;
    lastError: string | null;
  }> = threatFeedService?.metadata?.feeds || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Server size={18} className="text-emerald-400" />
            <h1 className="text-xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
              System Health, RBAC & Recovery Control
            </h1>
            <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-[10px] font-mono font-bold text-emerald-400">
              ADMIN ONLY
            </span>
            {health?.storageDurability && (
              <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-[10px] font-mono font-bold text-amber-400">
                {health.storageDurability.label}
              </span>
            )}
          </div>
          <p className="text-xs text-zinc-500 mt-1 font-mono">
            Passive telemetry cold load with on-demand live probes, RBAC suspension governance, SHA-256 backup restore, and X-Request-Id error tracking.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void handleProbe("all")}
            disabled={busyAction === "probe:all"}
            className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-mono text-xs font-bold flex items-center gap-1.5 cursor-pointer"
          >
            <Activity size={13} className={busyAction === "probe:all" ? "animate-spin" : ""} />
            <span>{busyAction === "probe:all" ? "Probing..." : "Probe Live Dependencies"}</span>
          </button>
          <button
            type="button"
            onClick={() => void loadOverview(undefined, true)}
            disabled={loading}
            className="px-3.5 py-2 rounded-lg bg-[#141416] hover:bg-zinc-800 border border-zinc-700 text-zinc-200 font-mono text-xs font-bold flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw size={13} className={loading ? "animate-spin" : ""} />
            <span>Refresh Overview</span>
          </button>
        </div>
      </div>

      {notice && (
        <div
          className={`p-3 rounded-lg border text-xs font-mono flex items-center justify-between gap-3 ${
            notice.type === "ok"
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
              : "bg-rose-500/10 border-rose-500/30 text-rose-400"
          }`}
        >
          <span>{notice.text}</span>
          <button type="button" onClick={() => setNotice(null)} className="opacity-70 hover:opacity-100">
            <X size={14} />
          </button>
        </div>
      )}

      {/* System Health KPIs & Dependency Cards */}
      {health && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
            <div className="p-4 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800">
              <div className="text-[10px] uppercase text-zinc-500">Overall Health</div>
              <div className="mt-1.5 flex items-center justify-between">
                <span className={`px-2 py-0.5 rounded text-xs font-bold border ${statusTone(health.overallStatus)}`}>
                  {health.overallStatus}
                </span>
                <span className="text-[10px] text-zinc-500">
                  {health.lastProbedAt ? `Probed ${new Date(health.lastProbedAt).toLocaleTimeString()}` : "Passive view"}
                </span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800">
              <div className="text-[10px] uppercase text-zinc-500">Uptime / Memory / Port</div>
              <div className="text-sm font-bold text-zinc-100 mt-1">
                {formatUptime(health.uptimeSec)} · {Number(health.memoryRssMb ?? 0).toFixed(1)} MB RSS
              </div>
              <div className="text-[10px] text-zinc-500 mt-0.5">
                Heap {Number(health.heapUsedMb ?? 0).toFixed(1)}/{Number(health.heapTotalMb ?? 0).toFixed(1)} MB · Port {health.port ?? 3000}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800">
              <div className="text-[10px] uppercase text-zinc-500">API Requests & Latency</div>
              <div className="text-sm font-bold text-zinc-100 mt-1">
                {health.totalRequests} req · p50 {health.telemetry?.latencyP50Ms ?? 0}ms / p95 {health.telemetry?.latencyP95Ms ?? 0}ms
              </div>
              <div className="text-[10px] text-zinc-500 mt-0.5">
                2xx: {health.telemetry?.statusBreakdown.s2xx ?? 0} · 4xx: {health.telemetry?.statusBreakdown.s4xx ?? 0} · 429: {health.telemetry?.statusBreakdown.s429 ?? 0}
              </div>
            </div>

            <button
              type="button"
              onClick={jumpToErrorsTab}
              className="p-4 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 hover:border-zinc-700 text-left cursor-pointer transition-colors"
            >
              <div className="text-[10px] uppercase text-zinc-500 flex items-center justify-between">
                <span>5xx / 4xx Errors Tracked</span>
                <span className="text-blue-400">View →</span>
              </div>
              <div
                className={`text-sm font-bold mt-1 ${
                  health.recentErrorsCount > 0 ? "text-rose-400" : "text-emerald-400"
                }`}
              >
                {health.recentErrorsCount} 5xx · {health.recent4xxCount ?? 0} 4xx
              </div>
              <div className="text-[10px] text-zinc-500 mt-0.5">Correlated via X-Request-Id</div>
            </button>
          </div>

          <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-bold font-mono text-zinc-100 flex items-center gap-2">
                <Activity size={15} className="text-emerald-400" />
                <span>Service Dependency Diagnostics ({health.services.length})</span>
              </h2>
              {threatFeedBreakdown.length > 0 && (
                <button
                  type="button"
                  onClick={() => setExpandedFeeds((v) => !v)}
                  className="text-[11px] font-mono text-blue-400 hover:text-blue-300 flex items-center gap-1 cursor-pointer"
                >
                  <span>Threat Intel Feed Breakdown ({threatFeedBreakdown.length})</span>
                  {expandedFeeds ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {health.services.map((svc) => {
                const isProbeable = PROBEABLE_SERVICES.has(svc.id);
                const probingThis = busyAction === `probe:${svc.id}`;
                return (
                  <div
                    key={svc.id}
                    className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800/80 space-y-2 font-mono flex flex-col justify-between"
                  >
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-bold text-zinc-200 truncate">{svc.name}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border shrink-0 ${statusTone(
                            svc.status
                          )}`}
                        >
                          {svc.status}
                        </span>
                      </div>
                      <p className="text-[11px] text-zinc-400 leading-relaxed">{svc.detail}</p>
                    </div>
                    <div className="text-[10px] text-zinc-500 flex items-center justify-between pt-1 border-t border-zinc-800/60 tabular-nums">
                      <span>
                        {svc.latencyMs !== null && svc.latencyMs !== undefined
                          ? `${svc.latencyMs}ms`
                          : svc.probeMode === "LOCAL"
                          ? "Local Metric"
                          : "Unprobed"}
                      </span>
                      {isProbeable ? (
                        <button
                          type="button"
                          onClick={() => void handleProbe(svc.id)}
                          disabled={probingThis || (svc.cooldownRemainingSec ?? 0) > 0}
                          className="px-2 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 disabled:opacity-50 text-zinc-200 text-[10px] font-bold cursor-pointer"
                        >
                          {probingThis
                            ? "Probing..."
                            : (svc.cooldownRemainingSec ?? 0) > 0
                            ? `${svc.cooldownRemainingSec}s`
                            : "Probe"}
                        </button>
                      ) : (
                        <span>{svc.probeMode || "LOCAL"}</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {expandedFeeds && threatFeedBreakdown.length > 0 && (
              <div className="mt-3 p-3 rounded-lg bg-[#141416] border border-zinc-800 overflow-x-auto">
                <div className="text-[11px] font-mono font-bold text-zinc-300 mb-2">
                  Per-Feed Threat Intelligence Status
                </div>
                <table className="w-full text-left text-[11px] font-mono tabular-nums">
                  <thead className="text-[10px] uppercase text-zinc-500 border-b border-zinc-800">
                    <tr>
                      <th className="py-1.5 pr-3">Feed</th>
                      <th className="py-1.5 pr-3">Mode</th>
                      <th className="py-1.5 pr-3">Status</th>
                      <th className="py-1.5 pr-3">Ingested</th>
                      <th className="py-1.5 pr-3">Last Run</th>
                      <th className="py-1.5">Detail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {threatFeedBreakdown.map((f) => (
                      <tr key={f.id}>
                        <td className="py-1.5 pr-3 text-zinc-200 font-bold">{f.id}</td>
                        <td className="py-1.5 pr-3 text-zinc-400">{f.mode}</td>
                        <td className="py-1.5 pr-3">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                              f.status === "SYNCED"
                                ? "bg-emerald-500/10 text-emerald-400"
                                : f.status === "DEGRADED"
                                ? "bg-rose-500/10 text-rose-400"
                                : "bg-amber-500/10 text-amber-400"
                            }`}
                          >
                            {f.status}
                          </span>
                        </td>
                        <td className="py-1.5 pr-3 text-zinc-300">{f.totalIngested}</td>
                        <td className="py-1.5 pr-3 text-zinc-500">
                          {f.lastRun ? new Date(f.lastRun).toLocaleTimeString() : "Never"}
                        </td>
                        <td className="py-1.5 text-zinc-400 truncate max-w-xs">{f.lastError || f.name}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* User & Role Governance (RBAC) */}
      <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
          <div>
            <h2 className="text-sm font-bold font-mono text-zinc-100 flex items-center gap-2">
              <Users size={15} className="text-blue-400" />
              <span>RBAC User & Role Governance ({users.length})</span>
            </h2>
            <p className="text-[10px] font-mono text-zinc-500 mt-0.5">
              Self-modification, primary admin demotion, and last active admin demotion/suspension enforced server-side.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setShowPermMatrix((v) => !v)}
              className="px-2.5 py-1.5 rounded bg-[#141416] hover:bg-zinc-800 border border-zinc-700 text-[11px] font-mono text-zinc-300 flex items-center gap-1 cursor-pointer"
            >
              <Shield size={12} className="text-blue-400" />
              <span>Permission Matrix</span>
            </button>
            <button
              type="button"
              onClick={() => setShowAddUserModal(true)}
              className="px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-mono font-bold flex items-center gap-1 cursor-pointer"
            >
              <Plus size={12} />
              <span>Pre-assign User</span>
            </button>
          </div>
        </div>

        {showPermMatrix && (
          <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800 overflow-x-auto text-[11px] font-mono">
            <table className="w-full text-left">
              <thead className="text-[10px] uppercase text-zinc-500 border-b border-zinc-800">
                <tr>
                  <th className="py-1.5 pr-3">Capability</th>
                  <th className="py-1.5 pr-3 text-emerald-400">ADMIN</th>
                  <th className="py-1.5 pr-3 text-blue-400">SOC_ANALYST</th>
                  <th className="py-1.5 text-zinc-400">SECURITY_VIEWER</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60 text-zinc-300">
                <tr>
                  <td className="py-1.5 pr-3">View Dashboards, Threats & Timelines</td>
                  <td className="py-1.5 pr-3 text-emerald-400">Allow</td>
                  <td className="py-1.5 pr-3 text-emerald-400">Allow</td>
                  <td className="py-1.5 text-emerald-400">Allow (Read-Only)</td>
                </tr>
                <tr>
                  <td className="py-1.5 pr-3">Run Scans, Malware Upload & Alert Triage</td>
                  <td className="py-1.5 pr-3 text-emerald-400">Allow</td>
                  <td className="py-1.5 pr-3 text-emerald-400">Allow</td>
                  <td className="py-1.5 text-rose-400">Denied (403)</td>
                </tr>
                <tr>
                  <td className="py-1.5 pr-3">Delete Alerts & Network Threshold Tuning</td>
                  <td className="py-1.5 pr-3 text-emerald-400">Allow</td>
                  <td className="py-1.5 pr-3 text-rose-400">Denied (403)</td>
                  <td className="py-1.5 text-rose-400">Denied (403)</td>
                </tr>
                <tr>
                  <td className="py-1.5 pr-3">ML Performance, RBAC Governance & Backups</td>
                  <td className="py-1.5 pr-3 text-emerald-400">Allow</td>
                  <td className="py-1.5 pr-3 text-rose-400">Denied (403)</td>
                  <td className="py-1.5 text-rose-400">Denied (403)</td>
                </tr>
              </tbody>
            </table>
          </div>
        )}

        {/* Filter bar */}
        <div className="flex flex-wrap items-center gap-2 font-mono">
          <div className="relative flex-1 min-w-[200px]">
            <Search size={13} className="absolute left-2.5 top-2.5 text-zinc-500" />
            <input
              type="text"
              value={rbacSearch}
              onChange={(e) => setRbacSearch(e.target.value)}
              placeholder="Search user email, display name, or UID..."
              className="w-full pl-8 pr-3 py-1.5 rounded bg-[#141416] border border-zinc-800 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-zinc-600"
            />
          </div>
          <select
            aria-label="Filter RBAC role"
            value={rbacRoleFilter}
            onChange={(e) => setRbacRoleFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded bg-[#141416] border border-zinc-800 text-xs text-zinc-200"
          >
            <option value="ALL">All Roles</option>
            <option value="ADMIN">ADMIN</option>
            <option value="SOC_ANALYST">SOC_ANALYST</option>
            <option value="SECURITY_VIEWER">SECURITY_VIEWER</option>
          </select>
          <select
            aria-label="Filter RBAC status"
            value={rbacStatusFilter}
            onChange={(e) => setRbacStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded bg-[#141416] border border-zinc-800 text-xs text-zinc-200"
          >
            <option value="ALL">All Status</option>
            <option value="ACTIVE">ACTIVE</option>
            <option value="SUSPENDED">SUSPENDED</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="border-b border-zinc-800 text-[10px] uppercase text-zinc-500">
              <tr>
                <th className="py-2 pr-3">Account</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Updated / Last Seen</th>
                <th className="py-2 text-right">Governance Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredUsers.map((u) => {
                const isSelf = u.email.toLowerCase() === (user?.email || "").toLowerCase();
                const isImmutable = Boolean(u.immutableAdmin || u.isPrimaryAdmin);
                const locked = isImmutable || isSelf;
                const status = u.status || "ACTIVE";
                return (
                  <tr key={u.uid || u.email}>
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-2">
                        <span className="text-zinc-200 font-bold">{u.email}</span>
                        {(u.preAssigned || !u.uid) && (
                          <span className="px-1.5 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-[9px] text-blue-400">
                            Pending First Sign-In
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-zinc-500">
                        {u.displayName} · {u.uid ? `UID ${u.uid.slice(0, 14)}` : "uid: null"}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          u.role === "ADMIN"
                            ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                            : u.role === "SOC_ANALYST"
                            ? "bg-blue-500/10 text-blue-400 border-blue-500/30"
                            : "bg-zinc-800 text-zinc-300 border-zinc-700"
                        }`}
                      >
                        {u.role}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          status === "SUSPENDED"
                            ? "bg-rose-500/10 text-rose-400 border-rose-500/30"
                            : "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                        }`}
                      >
                        {status}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-zinc-500 text-[10px]">
                      <div>By {u.updatedBy || u.assignedBy || "system"}</div>
                      <div className="text-zinc-600">{u.reason ? `Note: ${u.reason}` : u.lastSeenAt || ""}</div>
                    </td>
                    <td className="py-2.5 text-right">
                      {locked ? (
                        <span className="text-[10px] text-zinc-500">
                          {isImmutable ? "Primary Admin Immutable" : "Self-Edit Locked"}
                        </span>
                      ) : (
                        <div className="inline-flex items-center gap-2">
                          <select
                            aria-label={`Role for ${u.email}`}
                            value={u.role}
                            onChange={(e) => {
                              setRbacReason("");
                              setPendingRbacEdit({
                                user: u,
                                nextRole: e.target.value as Exclude<RbacRole, "GUEST">,
                              });
                            }}
                            className="px-2 py-1 rounded bg-[#141416] border border-zinc-700 text-[11px] text-zinc-200 font-mono"
                          >
                            <option value="ADMIN">ADMIN</option>
                            <option value="SOC_ANALYST">SOC_ANALYST</option>
                            <option value="SECURITY_VIEWER">SECURITY_VIEWER</option>
                          </select>
                          <button
                            type="button"
                            onClick={() => {
                              setRbacReason("");
                              setPendingRbacEdit({
                                user: u,
                                nextStatus: status === "SUSPENDED" ? "ACTIVE" : "SUSPENDED",
                              });
                            }}
                            className={`px-2 py-1 rounded border text-[10px] font-bold flex items-center gap-1 cursor-pointer ${
                              status === "SUSPENDED"
                                ? "bg-emerald-500/10 hover:bg-emerald-500/20 border-emerald-500/30 text-emerald-400"
                                : "bg-rose-500/10 hover:bg-rose-500/20 border-rose-500/30 text-rose-400"
                            }`}
                          >
                            {status === "SUSPENDED" ? <UserCheck size={11} /> : <UserX size={11} />}
                            <span>{status === "SUSPENDED" ? "Reactivate" : "Suspend"}</span>
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Backups & Audit/Errors Split Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Backups & Recovery Verification */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 dark:border-zinc-800 pb-3">
            <div>
              <h2 className="text-sm font-bold font-mono text-zinc-100 flex items-center gap-2">
                <Archive size={15} className="text-emerald-400" />
                <span>Verified State Backups ({backups.length}/10)</span>
              </h2>
              <p className="text-[10px] font-mono text-zinc-500 mt-0.5">
                {health?.storageDurability?.ephemeralWarning ||
                  "Snapshots stored on local container disk with webhook secrets redacted."}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleCreateBackup()}
              disabled={busyAction === "backup:create"}
              className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-[11px] font-mono font-bold flex items-center gap-1.5 cursor-pointer shrink-0"
            >
              <HardDrive size={12} />
              <span>{busyAction === "backup:create" ? "Creating..." : "Create Snapshot"}</span>
            </button>
          </div>

          {backups.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-zinc-500">
              No backup snapshots created yet. Create one to seal current RBAC, scan, ML, and audit state.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[430px] overflow-y-auto pr-1">
              {backups.map((b) => {
                const verification = verifyMap[b.backupId];
                return (
                  <div
                    key={b.backupId}
                    className="p-3 rounded-lg bg-[#141416] border border-zinc-800/80 font-mono text-xs space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-bold text-zinc-200 truncate">{b.backupId}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] font-bold border ${
                            b.triggerType === "PRE_RESTORE"
                              ? "bg-amber-500/10 text-amber-400 border-amber-500/30"
                              : "bg-zinc-800 text-zinc-400 border-zinc-700"
                          }`}
                        >
                          {b.triggerType || "MANUAL"}
                        </span>
                        {b.hmacSigned && (
                          <span className="px-1.5 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-[9px] text-blue-400">
                            HMAC
                          </span>
                        )}
                      </div>
                      <span className="text-[10px] text-zinc-500 tabular-nums">
                        {new Date(b.createdAt).toLocaleString()}
                      </span>
                    </div>

                    <div className="text-[10px] text-zinc-400 flex flex-wrap items-center justify-between gap-2 tabular-nums">
                      <span>
                        {b.fileCount} files · {(Number(b.totalBytes ?? 0) / 1024).toFixed(1)} KB · Secrets Excluded
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleVerifyBackup(b.backupId)}
                          disabled={busyAction === `backup:verify:${b.backupId}`}
                          className="px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                        >
                          <ShieldCheck size={11} className="text-emerald-400" />
                          <span>Verify</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleInspectBackup(b.backupId)}
                          className="px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                        >
                          <Eye size={11} className="text-blue-400" />
                          <span>Inspect</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDownloadBackup(b.backupId)}
                          className="px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                        >
                          <Download size={11} className="text-zinc-300" />
                          <span>.zip</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleStartRestore(b.backupId)}
                          className="px-2 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-300 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                        >
                          <RotateCcw size={11} />
                          <span>Restore</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTargetId(b.backupId)}
                          aria-label={`Delete ${b.backupId}`}
                          className="px-2 py-1 rounded bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-400 text-[10px] font-bold cursor-pointer"
                        >
                          <Trash2 size={11} />
                        </button>
                      </div>
                    </div>

                    {verification && (
                      <div
                        className={`text-[10px] flex items-center gap-1 ${
                          verification.valid ? "text-emerald-400" : "text-rose-400"
                        }`}
                      >
                        {verification.valid ? <CheckCircle2 size={11} /> : <AlertTriangle size={11} />}
                        <span>
                          {verification.valid
                            ? `Verified ${verification.verifiedFiles.length} SHA-256 checksums clean`
                            : `TAMPER ALERT: mismatched=[${verification.mismatchedFiles.join(", ")}], missing=[${verification.missingFiles.join(", ")}], unexpected=[${(verification.unexpectedFiles || []).join(", ")}]`}
                        </span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Unified Audit Trail & Request Errors Workbench */}
        <div
          ref={auditRef}
          className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 dark:border-zinc-800 pb-3">
            <h2 className="text-sm font-bold font-mono text-zinc-100 flex items-center gap-2">
              <ScrollText size={15} className="text-amber-400" />
              <span>Audit Trail & Request Errors ({auditTotal})</span>
            </h2>
            <div className="flex items-center gap-1.5 font-mono">
              <button
                type="button"
                onClick={() =>
                  void downloadAdminAuditExport("csv", {
                    q: auditSearch,
                    severity: auditSeverity,
                    window: auditWindow,
                    tab: auditTab,
                  })
                }
                className="px-2.5 py-1 rounded bg-[#141416] hover:bg-zinc-800 border border-zinc-700 text-[10px] text-zinc-200 font-bold cursor-pointer"
              >
                Export CSV
              </button>
              <button
                type="button"
                onClick={() =>
                  void downloadAdminAuditExport("json", {
                    q: auditSearch,
                    severity: auditSeverity,
                    window: auditWindow,
                    tab: auditTab,
                  })
                }
                className="px-2.5 py-1 rounded bg-[#141416] hover:bg-zinc-800 border border-zinc-700 text-[10px] text-zinc-200 font-bold cursor-pointer"
              >
                Export JSON
              </button>
            </div>
          </div>

          {/* Subtabs */}
          <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
            {(
              [
                { id: "all", label: "All Events" },
                { id: "audit", label: "Audit Trail" },
                { id: "errors", label: `Request Errors (${(health?.recentErrorsCount ?? 0) + (health?.recent4xxCount ?? 0)})` },
                { id: "rbac", label: "RBAC & Security" },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => {
                  setAuditTab(t.id);
                  void queryAuditTab({ tab: t.id });
                }}
                className={`px-2.5 py-1 rounded border cursor-pointer font-bold ${
                  auditTab === t.id
                    ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-400"
                    : "bg-[#141416] border-zinc-800 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* Filters */}
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <div className="relative flex-1 min-w-[160px]">
              <Search size={12} className="absolute left-2.5 top-2.5 text-zinc-500" />
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void queryAuditTab();
                }}
                placeholder="Search actor, action, or req_... ID"
                className="w-full pl-7 pr-2.5 py-1.5 rounded bg-[#141416] border border-zinc-800 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-zinc-600"
              />
            </div>
            {auditTab !== "errors" && (
              <>
                <select
                  aria-label="Filter audit severity"
                  value={auditSeverity}
                  onChange={(e) => setAuditSeverity(e.target.value)}
                  className="px-2 py-1.5 rounded bg-[#141416] border border-zinc-800 text-[11px] text-zinc-200"
                >
                  <option value="ALL">All Sev</option>
                  <option value="INFO">INFO</option>
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
                <select
                  aria-label="Filter audit time window"
                  value={auditWindow}
                  onChange={(e) => setAuditWindow(e.target.value as TimeWindow)}
                  className="px-2 py-1.5 rounded bg-[#141416] border border-zinc-800 text-[11px] text-zinc-200"
                >
                  <option value="all">All Time</option>
                  <option value="15m">15m</option>
                  <option value="1h">1h</option>
                  <option value="24h">24h</option>
                  <option value="7d">7d</option>
                </select>
              </>
            )}
            <button
              type="button"
              onClick={() => void queryAuditTab()}
              disabled={auditLoading}
              className="px-2.5 py-1.5 rounded bg-zinc-800 hover:bg-zinc-700 text-[11px] font-bold text-zinc-200 cursor-pointer"
            >
              {auditLoading ? "..." : "Apply"}
            </button>
          </div>

          {/* Feed List */}
          <div className="space-y-2 max-h-[340px] overflow-y-auto pr-1">
            {auditTab === "errors" ? (
              requestErrors.length === 0 ? (
                <div className="py-8 text-center text-xs font-mono text-zinc-500">
                  No 4xx/5xx API errors recorded in this session.
                </div>
              ) : (
                requestErrors.map((errItem) => (
                  <button
                    key={errItem.id}
                    type="button"
                    onClick={() => setSelectedDetail({ kind: "error", item: errItem })}
                    className="w-full text-left p-2.5 rounded-lg bg-rose-950/15 hover:bg-rose-950/25 border border-rose-900/40 text-[11px] font-mono space-y-1 cursor-pointer"
                  >
                    <div className="flex items-center justify-between text-[10px]">
                      <span className="text-rose-400 font-bold">
                        HTTP {errItem.statusCode} · {errItem.method} {errItem.path}
                      </span>
                      <span className="text-zinc-500 tabular-nums">
                        {new Date(errItem.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div className="text-zinc-200 break-words">{errItem.message}</div>
                    <div className="text-[10px] text-zinc-500 flex justify-between">
                      <span>Request ID: {errItem.requestId}</span>
                      <span>{errItem.durationMs ?? 0}ms</span>
                    </div>
                  </button>
                ))
              )
            ) : auditLogs.length === 0 ? (
              <div className="py-8 text-center text-xs font-mono text-zinc-500">
                No audit records match your active filters.
              </div>
            ) : (
              auditLogs.map((entry) => (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => setSelectedDetail({ kind: "audit", item: entry })}
                  className="w-full text-left p-2.5 rounded-lg bg-[#141416] hover:bg-zinc-900 border border-zinc-800/80 text-[11px] font-mono space-y-1 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2 text-[10px]">
                    <span className="flex items-center gap-1.5 min-w-0">
                      <span className={`px-1.5 py-0.2 rounded border text-[9px] font-bold ${severityTone(entry.severity)}`}>
                        {entry.severity}
                      </span>
                      <strong className="text-emerald-400">{entry.service}</strong>
                      <span className="text-zinc-400 truncate">· {entry.action}</span>
                    </span>
                    <span className="text-zinc-500 shrink-0 tabular-nums">
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="text-zinc-300 break-words">{entry.summary}</div>
                  <div className="text-[10px] text-zinc-500 flex flex-wrap justify-between gap-2">
                    <span>Actor: {entry.actor}</span>
                    {entry.requestId && <span>{entry.requestId}</span>}
                  </div>
                </button>
              ))
            )}
          </div>

          {auditCursor !== null && (
            <button
              type="button"
              onClick={() => void queryAuditTab({ append: true, cursor: auditCursor })}
              disabled={auditLoading}
              className="w-full py-1.5 rounded bg-[#141416] hover:bg-zinc-800 border border-zinc-800 text-[11px] font-mono font-bold text-zinc-300 cursor-pointer"
            >
              {auditLoading ? "Loading..." : "Load More Events"}
            </button>
          )}
        </div>
      </div>

      {/* Modal: Pre-assign User */}
      {showAddUserModal && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handlePreAssignUser}
            className="w-full max-w-md rounded-xl bg-[#0f0f10] border border-zinc-800 p-5 space-y-4 font-mono"
          >
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <h3 className="text-sm font-bold text-zinc-100">Pre-assign RBAC User</h3>
              <button type="button" onClick={() => setShowAddUserModal(false)} className="text-zinc-500 hover:text-zinc-300">
                <X size={16} />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-[10px] uppercase text-zinc-500 mb-1">Email Address</label>
                <input
                  type="email"
                  required
                  value={newUserEmail}
                  onChange={(e) => setNewUserEmail(e.target.value)}
                  placeholder="analyst@organization.com"
                  className="w-full px-3 py-2 rounded bg-[#141416] border border-zinc-700 text-zinc-100"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-zinc-500 mb-1">Display Name (Optional)</label>
                <input
                  type="text"
                  value={newUserName}
                  onChange={(e) => setNewUserName(e.target.value)}
                  placeholder="Jane Doe"
                  className="w-full px-3 py-2 rounded bg-[#141416] border border-zinc-700 text-zinc-100"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-zinc-500 mb-1">Assigned Role</label>
                <select
                  value={newUserRole}
                  onChange={(e) => setNewUserRole(e.target.value as Exclude<RbacRole, "GUEST">)}
                  className="w-full px-3 py-2 rounded bg-[#141416] border border-zinc-700 text-zinc-100"
                >
                  <option value="SOC_ANALYST">SOC_ANALYST</option>
                  <option value="SECURITY_VIEWER">SECURITY_VIEWER</option>
                  <option value="ADMIN">ADMIN</option>
                </select>
              </div>
              <div>
                <label className="block text-[10px] uppercase text-zinc-500 mb-1">Governance Reason (Optional)</label>
                <input
                  type="text"
                  value={newUserReason}
                  onChange={(e) => setNewUserReason(e.target.value)}
                  placeholder="Onboarding Tier-2 SOC teammate"
                  className="w-full px-3 py-2 rounded bg-[#141416] border border-zinc-700 text-zinc-100"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowAddUserModal(false)}
                className="px-3 py-1.5 rounded bg-zinc-800 text-zinc-300 text-xs cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyAction === "rbac:add"}
                className="px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold cursor-pointer"
              >
                {busyAction === "rbac:add" ? "Saving..." : "Pre-assign Role"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Modal: Confirm RBAC Role/Suspend Change */}
      {pendingRbacEdit && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl bg-[#0f0f10] border border-zinc-800 p-5 space-y-4 font-mono">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <h3 className="text-sm font-bold text-zinc-100 flex items-center gap-2">
                <ShieldAlert size={15} className="text-amber-400" />
                <span>Confirm Access Governance Change</span>
              </h3>
              <button type="button" onClick={() => setPendingRbacEdit(null)} className="text-zinc-500 hover:text-zinc-300">
                <X size={16} />
              </button>
            </div>
            <p className="text-xs text-zinc-300">
              Target: <strong className="text-zinc-100">{pendingRbacEdit.user.email}</strong>
              <br />
              {pendingRbacEdit.nextRole && `New Role: ${pendingRbacEdit.user.role} → ${pendingRbacEdit.nextRole}`}
              {pendingRbacEdit.nextStatus && `New Status: ${pendingRbacEdit.user.status || "ACTIVE"} → ${pendingRbacEdit.nextStatus}`}
            </p>
            <div>
              <label className="block text-[10px] uppercase text-zinc-500 mb-1">Audit Reason (Recommended)</label>
              <input
                type="text"
                value={rbacReason}
                onChange={(e) => setRbacReason(e.target.value)}
                placeholder="Ticket # or operational reason..."
                className="w-full px-3 py-2 rounded bg-[#141416] border border-zinc-700 text-xs text-zinc-100"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingRbacEdit(null)}
                className="px-3 py-1.5 rounded bg-zinc-800 text-zinc-300 text-xs cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void confirmRbacUpdate()}
                disabled={Boolean(busyAction)}
                className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 text-white text-xs font-bold cursor-pointer"
              >
                Confirm & Audit
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Backup Inspect Drawer */}
      {inspectedBackup && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl bg-[#0f0f10] border border-zinc-800 p-5 space-y-4 font-mono max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <div>
                <h3 className="text-sm font-bold text-zinc-100">Snapshot Inspection: {inspectedBackup.manifest.backupId}</h3>
                <p className="text-[10px] text-zinc-500">
                  Manifest SHA-256: {inspectedBackup.manifest.manifestSha256}
                </p>
              </div>
              <button type="button" onClick={() => setInspectedBackup(null)} className="text-zinc-500 hover:text-zinc-300">
                <X size={16} />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
              <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                <div className="text-[9px] text-zinc-500 uppercase">Integrity</div>
                <div className={inspectedBackup.verification.valid ? "text-emerald-400 font-bold" : "text-rose-400 font-bold"}>
                  {inspectedBackup.verification.valid ? "VERIFIED" : "TAMPERED"}
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                <div className="text-[9px] text-zinc-500 uppercase">Secrets Excluded</div>
                <div className="text-emerald-400 font-bold">
                  {inspectedBackup.manifest.secretsExcluded !== false ? "YES (Redacted)" : "NO"}
                </div>
              </div>
              <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                <div className="text-[9px] text-zinc-500 uppercase">Trigger</div>
                <div className="text-zinc-200 font-bold">{inspectedBackup.manifest.triggerType || "MANUAL"}</div>
              </div>
              <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                <div className="text-[9px] text-zinc-500 uppercase">Files / Bytes</div>
                <div className="text-zinc-200 font-bold">
                  {inspectedBackup.manifest.fileCount} / {inspectedBackup.manifest.totalBytes} B
                </div>
              </div>
            </div>

            <table className="w-full text-left text-[11px] tabular-nums">
              <thead className="text-[10px] uppercase text-zinc-500 border-b border-zinc-800">
                <tr>
                  <th className="py-1.5 pr-3">File</th>
                  <th className="py-1.5 pr-3">Records</th>
                  <th className="py-1.5 pr-3">Size</th>
                  <th className="py-1.5">SHA-256 Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {inspectedBackup.manifest.files.map((f) => (
                  <tr key={f.filename}>
                    <td className="py-1.5 pr-3 text-zinc-200 font-bold">{f.filename}</td>
                    <td className="py-1.5 pr-3 text-zinc-300">{f.recordCount ?? "-"}</td>
                    <td className="py-1.5 pr-3 text-zinc-400">{(f.sizeBytes / 1024).toFixed(1)} KB</td>
                    <td className="py-1.5 text-zinc-500 break-all text-[10px]">{f.sha256}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Modal: 2-Step Safe Restore */}
      {restorePreview && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="w-full max-w-xl rounded-xl bg-[#0f0f10] border border-amber-500/40 p-5 space-y-4 font-mono max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <h3 className="text-sm font-bold text-amber-400 flex items-center gap-2">
                <RotateCcw size={15} />
                <span>2-Step Verified Restore: {restorePreview.backupId}</span>
              </h3>
              <button type="button" onClick={() => setRestorePreview(null)} className="text-zinc-500 hover:text-zinc-300">
                <X size={16} />
              </button>
            </div>

            <div className="space-y-1.5 text-[11px] text-amber-300/90 bg-amber-500/10 border border-amber-500/30 p-3 rounded-lg">
              {restorePreview.warnings.map((w, idx) => (
                <div key={idx}>• {w}</div>
              ))}
            </div>

            <div className="space-y-1.5 max-h-48 overflow-y-auto">
              {restorePreview.fileDiffs.map((d) => (
                <div key={d.filename} className="p-2 rounded bg-[#141416] border border-zinc-800 text-[11px] flex justify-between gap-2">
                  <span className="text-zinc-200 font-bold">{d.filename}</span>
                  <span className={d.changed ? "text-amber-400" : "text-zinc-500"}>{d.summary}</span>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <label className="block text-[11px] text-zinc-300">
                Type <strong className="text-amber-400">{restorePreview.expectedConfirmToken}</strong> to confirm atomic restore:
              </label>
              <input
                type="text"
                value={restoreConfirmInput}
                onChange={(e) => setRestoreConfirmInput(e.target.value)}
                placeholder={restorePreview.expectedConfirmToken}
                className="w-full px-3 py-2 rounded bg-[#141416] border border-zinc-700 text-xs text-zinc-100"
              />
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRestorePreview(null)}
                className="px-3 py-1.5 rounded bg-zinc-800 text-zinc-300 text-xs cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmRestore()}
                disabled={
                  busyAction === "backup:restore" ||
                  restoreConfirmInput.trim() !== restorePreview.expectedConfirmToken
                }
                className="px-3.5 py-1.5 rounded bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-xs font-bold cursor-pointer"
              >
                {busyAction === "backup:restore" ? "Restoring..." : "Execute Atomic Restore"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Delete Backup Confirm */}
      {deleteTargetId && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl bg-[#0f0f10] border border-rose-500/40 p-5 space-y-4 font-mono">
            <h3 className="text-sm font-bold text-rose-400">Delete Backup Snapshot?</h3>
            <p className="text-xs text-zinc-300">
              This permanently removes <strong>{deleteTargetId}</strong> from local disk and records an audit event.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteTargetId(null)}
                className="px-3 py-1.5 rounded bg-zinc-800 text-zinc-300 text-xs cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmDelete()}
                disabled={Boolean(busyAction)}
                className="px-3 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold cursor-pointer"
              >
                Delete Snapshot
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Audit / Request Error Detail */}
      {selectedDetail && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl bg-[#0f0f10] border border-zinc-800 p-5 space-y-3 font-mono">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <h3 className="text-sm font-bold text-zinc-100">
                {selectedDetail.kind === "error" ? "Request Error Telemetry" : "Audit Event Detail"}
              </h3>
              <button type="button" onClick={() => setSelectedDetail(null)} className="text-zinc-500 hover:text-zinc-300">
                <X size={16} />
              </button>
            </div>

            {selectedDetail.kind === "error" ? (
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between bg-[#141416] p-2 rounded border border-zinc-800">
                  <span className="text-zinc-400">X-Request-Id: {selectedDetail.item.requestId}</span>
                  <button
                    type="button"
                    onClick={() => copyText(selectedDetail.item.requestId)}
                    className="text-blue-400 hover:text-blue-300 flex items-center gap-1 text-[10px] cursor-pointer"
                  >
                    <Copy size={11} /> Copy
                  </button>
                </div>
                <div className="text-rose-400 font-bold">
                  HTTP {selectedDetail.item.statusCode} ({selectedDetail.item.errorCode || "ERROR"}) · {selectedDetail.item.method} {selectedDetail.item.path}
                </div>
                <div className="text-zinc-300">{selectedDetail.item.message}</div>
                {selectedDetail.item.actorEmail && (
                  <div className="text-zinc-400 text-[11px]">
                    Actor: {selectedDetail.item.actorEmail} ({selectedDetail.item.actorRole})
                  </div>
                )}
                {selectedDetail.item.stackPreview && (
                  <pre className="p-2.5 rounded bg-black/60 border border-zinc-800 text-[10px] text-zinc-400 overflow-x-auto whitespace-pre-wrap">
                    {selectedDetail.item.stackPreview}
                  </pre>
                )}
              </div>
            ) : (
              <div className="space-y-2 text-xs">
                {selectedDetail.item.requestId && (
                  <div className="flex items-center justify-between bg-[#141416] p-2 rounded border border-zinc-800">
                    <span className="text-zinc-400">X-Request-Id: {selectedDetail.item.requestId}</span>
                    <button
                      type="button"
                      onClick={() => copyText(selectedDetail.item.requestId!)}
                      className="text-blue-400 hover:text-blue-300 flex items-center gap-1 text-[10px] cursor-pointer"
                    >
                      <Copy size={11} /> Copy
                    </button>
                  </div>
                )}
                <div className="text-emerald-400 font-bold">
                  {selectedDetail.item.service} · {selectedDetail.item.action} ({selectedDetail.item.severity})
                </div>
                <div className="text-zinc-300">{selectedDetail.item.summary}</div>
                <div className="text-[11px] text-zinc-500">
                  Actor: {selectedDetail.item.actor} · {new Date(selectedDetail.item.timestamp).toLocaleString()}
                </div>
                {selectedDetail.item.metadata && (
                  <pre className="p-2.5 rounded bg-black/60 border border-zinc-800 text-[10px] text-zinc-400 overflow-x-auto">
                    {JSON.stringify(selectedDetail.item.metadata, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
