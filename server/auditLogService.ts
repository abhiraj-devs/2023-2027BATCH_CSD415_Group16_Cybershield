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

export interface PersistentAuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorRole?: string;
  service: AuditServiceName;
  action: string;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  targetId?: string;
  summary: string;
  metadata?: Record<string, unknown>;
}

export interface AuditQueryOptions {
  limit?: number;
  service?: string;
  actor?: string;
  search?: string;
}

const MAX_AUDIT_ENTRIES = 1000;
const DEFAULT_AUDIT_PATH = path.resolve(process.cwd(), "data", "audit_logs.json");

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

  public flushSync(): void {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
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
    severity?: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    targetId?: string;
    summary: string;
    metadata?: Record<string, unknown>;
    timestamp?: string;
  }): PersistentAuditEntry {
    const entry: PersistentAuditEntry = {
      id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: input.timestamp || new Date().toISOString(),
      actor: String(input.actor || "system").slice(0, 200),
      actorRole: input.actorRole ? String(input.actorRole).slice(0, 40) : undefined,
      service: input.service,
      action: String(input.action || "EVENT").slice(0, 100),
      severity: input.severity || "INFO",
      targetId: input.targetId ? String(input.targetId).slice(0, 160) : undefined,
      summary: String(input.summary || "").slice(0, 500),
      metadata: input.metadata,
    };

    this.entries.unshift(entry);
    if (this.entries.length > MAX_AUDIT_ENTRIES) {
      this.entries.length = MAX_AUDIT_ENTRIES;
    }
    this.schedulePersist();
    return entry;
  }

  public query(options: AuditQueryOptions = {}): PersistentAuditEntry[] {
    const limit = Math.min(Math.max(1, Number(options.limit) || 100), MAX_AUDIT_ENTRIES);
    const serviceFilter = options.service?.trim().toUpperCase();
    const actorFilter = options.actor?.trim().toLowerCase();
    const search = options.search?.trim().toLowerCase();

    return this.entries
      .filter((entry) => {
        if (serviceFilter && serviceFilter !== "ALL" && entry.service !== serviceFilter) return false;
        if (actorFilter && entry.actor.toLowerCase() !== actorFilter) return false;
        if (search) {
          const hay = `${entry.actor} ${entry.service} ${entry.action} ${entry.summary} ${entry.targetId || ""}`.toLowerCase();
          if (!hay.includes(search)) return false;
        }
        return true;
      })
      .slice(0, limit);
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
