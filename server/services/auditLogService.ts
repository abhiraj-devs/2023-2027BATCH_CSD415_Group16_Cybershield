import fs from "fs";
import path from "path";

export type AuditServiceName =
  | "AUTH_RBAC"
  | "ALERTS"
  | "WEBHOOKS"
  | "PHISHING"
  | "EMAIL_PHISHING"
  | "MALWARE"
  | "NETWORK_TELEMETRY"
  | "THREAT_INTEL"
  | "AI_ANALYSIS"
  | "SYSTEM";

export type AuditSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface PersistentAuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorRole?: string;
  service: AuditServiceName;
  action: string;
  severity: AuditSeverity;
  targetId?: string;
  requestId?: string;
  summary: string;
  metadata?: Record<string, unknown>;
}

export interface AuditQueryOptions {
  limit?: number;
  cursor?: number;
  service?: string;
  actor?: string;
  search?: string;
  tab?: "all" | "audit" | "rbac_security";
  severity?: string;
  window?: "15m" | "1h" | "24h" | "7d" | "all";
}

const MAX_AUDIT_ENTRIES = 1000;
const DEDUPE_WINDOW_MS = 5000;
const DEFAULT_AUDIT_PATH = path.resolve(process.cwd(), "data", "audit_logs.json");

const WINDOW_MS: Record<string, number> = {
  "15m": 15 * 60 * 1000,
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};

export function neutralizeCsvFormula(raw: unknown): string {
  const s = String(raw ?? "").replace(/\r?\n/g, " ");
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

export class AuditLogService {
  private entries: PersistentAuditEntry[] = [];
  private filePath: string;
  private persistTimer: NodeJS.Timeout | null = null;
  private readonly persistOnWrite: boolean;

  constructor(filePath = DEFAULT_AUDIT_PATH, persistOnWrite = true) {
    this.filePath = filePath;
    this.persistOnWrite = persistOnWrite;
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(this.filePath)) return;
      const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      if (Array.isArray(parsed)) {
        this.entries = parsed.slice(0, MAX_AUDIT_ENTRIES);
      }
    } catch {
      this.entries = [];
    }
  }

  public reloadFromDisk(): void {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
    this.entries = [];
    this.loadFromDisk();
  }

  public flushSync(): void {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
    if (!this.persistOnWrite) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmpPath = `${this.filePath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.entries.slice(0, MAX_AUDIT_ENTRIES), null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      fs.renameSync(tmpPath, this.filePath);
    } catch {
      // Non-fatal persistence error
    }
  }

  private schedulePersist(): void {
    if (!this.persistOnWrite || this.persistTimer) return;
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      this.flushSync();
    }, 300);
    if (typeof this.persistTimer.unref === "function") {
      this.persistTimer.unref();
    }
  }

  public record(input: {
    actor: string;
    actorRole?: string;
    service: AuditServiceName;
    action: string;
    severity?: AuditSeverity;
    targetId?: string;
    requestId?: string;
    summary: string;
    metadata?: Record<string, unknown>;
    timestamp?: string;
    allowDuplicate?: boolean;
  }): PersistentAuditEntry {
    const actor = String(input.actor || "system").slice(0, 200);
    const action = String(input.action || "EVENT").slice(0, 100);
    const summary = String(input.summary || "").slice(0, 500);
    const nowIso = input.timestamp || new Date().toISOString();
    const nowMs = Date.parse(nowIso) || Date.now();

    if (!input.allowDuplicate) {
      const recentMatch = this.entries.slice(0, 15).find((e) => {
        if (e.actor !== actor || e.service !== input.service || e.action !== action || e.summary !== summary) {
          return false;
        }
        const entryMs = Date.parse(e.timestamp);
        return Number.isFinite(entryMs) && Math.abs(nowMs - entryMs) <= DEDUPE_WINDOW_MS;
      });
      if (recentMatch) {
        recentMatch.metadata = {
          ...(recentMatch.metadata || {}),
          suppressedDuplicates: Number(recentMatch.metadata?.suppressedDuplicates || 0) + 1,
        };
        return recentMatch;
      }
    }

    const entry: PersistentAuditEntry = {
      id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: nowIso,
      actor,
      actorRole: input.actorRole ? String(input.actorRole).slice(0, 40) : undefined,
      service: input.service,
      action,
      severity: input.severity || "INFO",
      targetId: input.targetId ? String(input.targetId).slice(0, 160) : undefined,
      requestId: input.requestId ? String(input.requestId).slice(0, 64) : undefined,
      summary,
      metadata: input.metadata,
    };

    this.entries.unshift(entry);
    if (this.entries.length > MAX_AUDIT_ENTRIES) {
      this.entries.length = MAX_AUDIT_ENTRIES;
    }
    this.schedulePersist();
    return entry;
  }

  private filterEntries(options: AuditQueryOptions): PersistentAuditEntry[] {
    const serviceFilter = options.service?.trim().toUpperCase();
    const actorFilter = options.actor?.trim().toLowerCase();
    const search = options.search?.trim().toLowerCase();
    const severityFilter = options.severity?.trim().toUpperCase();
    const tab = options.tab || "all";
    const winMs = options.window && options.window !== "all" ? WINDOW_MS[options.window] : undefined;
    const cutoffMs = winMs ? Date.now() - winMs : null;

    return this.entries.filter((entry) => {
      if (tab === "rbac_security") {
        const isSecurityAction =
          entry.service === "AUTH_RBAC" ||
          /RBAC|PRIVILEGE|FORBIDDEN|SUSPEND|TAMPER|BACKUP/i.test(entry.action);
        if (!isSecurityAction) return false;
      }
      if (serviceFilter && serviceFilter !== "ALL" && entry.service !== serviceFilter) return false;
      if (severityFilter && severityFilter !== "ALL" && entry.severity !== severityFilter) return false;
      if (actorFilter && entry.actor.toLowerCase() !== actorFilter) return false;
      if (cutoffMs !== null) {
        const tMs = Date.parse(entry.timestamp);
        if (!Number.isFinite(tMs) || tMs < cutoffMs) return false;
      }
      if (search) {
        const hay = `${entry.actor} ${entry.service} ${entry.action} ${entry.summary} ${entry.targetId || ""} ${entry.requestId || ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });
  }

  public query(options: AuditQueryOptions = {}): PersistentAuditEntry[] {
    const limit = Math.min(Math.max(1, Number(options.limit) || 100), MAX_AUDIT_ENTRIES);
    const offset = Math.max(0, Number(options.cursor) || 0);
    return this.filterEntries(options).slice(offset, offset + limit);
  }

  public queryPaginated(options: AuditQueryOptions = {}): {
    entries: PersistentAuditEntry[];
    total: number;
    nextCursor: number | null;
  } {
    const limit = Math.min(Math.max(1, Number(options.limit) || 25), MAX_AUDIT_ENTRIES);
    const offset = Math.max(0, Number(options.cursor) || 0);
    const filtered = this.filterEntries(options);
    const sliced = filtered.slice(offset, offset + limit);
    const nextCursor = offset + sliced.length < filtered.length ? offset + sliced.length : null;
    return { entries: sliced, total: filtered.length, nextCursor };
  }

  public exportAuditData(
    format: "csv" | "json",
    options: AuditQueryOptions = {}
  ): { mimeType: string; filename: string; content: string } {
    const rows = this.filterEntries({ ...options, limit: MAX_AUDIT_ENTRIES });
    const stamp = new Date().toISOString().slice(0, 10);

    if (format === "json") {
      return {
        mimeType: "application/json; charset=utf-8",
        filename: `cybershield-audit-${stamp}.json`,
        content: JSON.stringify({ exportedAt: new Date().toISOString(), count: rows.length, entries: rows }, null, 2),
      };
    }

    const header = [
      "id",
      "timestamp",
      "severity",
      "service",
      "action",
      "actor",
      "actorRole",
      "requestId",
      "targetId",
      "summary",
    ].join(",");

    const lines = rows.map((r) =>
      [
        neutralizeCsvFormula(r.id),
        neutralizeCsvFormula(r.timestamp),
        neutralizeCsvFormula(r.severity),
        neutralizeCsvFormula(r.service),
        neutralizeCsvFormula(r.action),
        neutralizeCsvFormula(r.actor),
        neutralizeCsvFormula(r.actorRole || ""),
        neutralizeCsvFormula(r.requestId || ""),
        neutralizeCsvFormula(r.targetId || ""),
        neutralizeCsvFormula(r.summary),
      ].join(",")
    );

    return {
      mimeType: "text/csv; charset=utf-8",
      filename: `cybershield-audit-${stamp}.csv`,
      content: [header, ...lines].join("\n") + "\n",
    };
  }

  public getStatus() {
    return {
      service: "auditLog",
      status: "ONLINE" as const,
      totalEntries: this.entries.length,
      maxEntries: MAX_AUDIT_ENTRIES,
      storagePath: path.relative(process.cwd(), this.filePath),
      latestEntryAt: this.entries[0]?.timestamp || null,
    };
  }
}

export const auditLogService = new AuditLogService();
