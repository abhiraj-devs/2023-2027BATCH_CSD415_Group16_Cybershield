import crypto from "crypto";
import {
  AlertSeverityLevel,
  WebhookService,
  getSeverityRank,
  sanitizeWebhookText,
} from "./webhookService";
import { auditLogService } from "./auditLogService";

export type AlertLifecycleStatus =
  | "NEW"
  | "ACKNOWLEDGED"
  | "INVESTIGATING"
  | "RESOLVED"
  | "FALSE_POSITIVE";

export type AlertRouteTarget =
  | "dashboard"
  | "phishing"
  | "emailPhishing"
  | "malware"
  | "network"
  | "threatIntel";

export interface AlertNote {
  id: string;
  author: string;
  text: string;
  createdAt: string;
}

export type EvidenceRefType = "URL" | "HASH" | "IP" | "DOMAIN" | "LOG" | "EMAIL" | "FILE" | "OTHER";

export interface AlertEvidenceReference {
  id: string;
  type: EvidenceRefType;
  value: string;
  note?: string;
  addedBy: string;
  addedAt: string;
}

export type IncidentTimelineEventType =
  | "INCIDENT_CREATED"
  | "ALERT_GENERATED"
  | "ANALYST_ASSIGNED"
  | "INVESTIGATION_STARTED"
  | "STATUS_CHANGED"
  | "SEVERITY_CHANGED"
  | "EVIDENCE_ADDED"
  | "NOTE_ADDED"
  | "AI_EXPLAINED"
  | "INCIDENT_RESOLVED";

export interface IncidentTimelineEntry {
  id: string;
  type: IncidentTimelineEventType;
  actor: string;
  actorRole?: string;
  summary: string;
  detail?: string;
  timestamp: string;
}

export interface AlertMetadata {
  cveId?: string;
  indicator?: string;
  indicatorCount?: number;
  routeTarget?: AlertRouteTarget;
  riskScore?: number;
  engineRatio?: string;
  sourceUrl?: string;
  isSimulated?: boolean;
}

export interface NormalizedAlert {
  id: string;
  eventType: string;
  severity: AlertSeverityLevel;
  status: AlertLifecycleStatus;
  acknowledged: boolean;
  title: string;
  description: string;
  message: string;
  source: string;
  fingerprint: string;
  occurrenceCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  createdAt: string;
  updatedAt: string;
  assignee?: string;
  assignedBy?: string;
  assignedAt?: string;
  acknowledgedBy?: string;
  acknowledgedAt?: string;
  resolvedBy?: string;
  resolvedAt?: string;
  resolutionReason?: string;
  webhookStatus:
    | "sent"
    | "failed"
    | "pending"
    | "disabled"
    | "filtered_threshold"
    | "skipped_dedupe"
    | "rate_limited";
  webhookError?: string;
  notes: AlertNote[];
  evidenceRefs: AlertEvidenceReference[];
  timeline: IncidentTimelineEntry[];
  metadata?: AlertMetadata;
}

export interface AlertCounts {
  total: number;
  unacknowledged: number;
  acknowledged: number;
  investigating: number;
  resolved: number;
  falsePositive: number;
  bySeverity: Record<AlertSeverityLevel, number>;
  sources: string[];
}

export interface SocAuditEntry {
  id: string;
  actor: string;
  action: string;
  targetId?: string;
  summary: string;
  timestamp: string;
}

const VALID_STATUSES = new Set<AlertLifecycleStatus>([
  "NEW",
  "ACKNOWLEDGED",
  "INVESTIGATING",
  "RESOLVED",
  "FALSE_POSITIVE",
]);

const VALID_EVIDENCE_TYPES = new Set<EvidenceRefType>([
  "URL",
  "HASH",
  "IP",
  "DOMAIN",
  "LOG",
  "EMAIL",
  "FILE",
  "OTHER",
]);

const MAX_ALERTS = 200;
const MAX_AUDIT_ENTRIES = 120;
const DEFAULT_SCAN_DEDUPE_MS = 60_000;
const DEFAULT_FEED_DEDUPE_MS = 24 * 60 * 60 * 1000;

export function normalizeAlertSeverity(raw: unknown): AlertSeverityLevel {
  const upper = String(raw || "LOW").toUpperCase().trim();
  if (upper === "CRITICAL") return "CRITICAL";
  if (upper === "HIGH") return "HIGH";
  if (upper === "MEDIUM") return "MEDIUM";
  return "LOW"; // Normalizes INFO -> LOW cleanly
}

export function normalizeAlertStatus(raw: unknown, legacyAck?: boolean): AlertLifecycleStatus {
  const upper = String(raw || "").toUpperCase().trim() as AlertLifecycleStatus;
  if (VALID_STATUSES.has(upper)) return upper;
  return legacyAck ? "ACKNOWLEDGED" : "NEW";
}

function collapseDuplicateLeadingTokens(segment: string): string {
  const words = segment.trim().split(/\s+/).filter(Boolean);
  if (words.length < 2) return segment.trim();

  // Case 1: Exact consecutive word repetition at start ("ServiceNow ServiceNow AI Platform" -> "ServiceNow AI Platform")
  if (words[0].toLowerCase() === words[1].toLowerCase()) {
    return collapseDuplicateLeadingTokens([words[0], ...words.slice(2)].join(" "));
  }

  // Case 2: Multi-word leading phrase repetition ("Foo Bar Foo Bar Baz" -> "Foo Bar Baz")
  const half = Math.floor(words.length / 2);
  for (let len = half; len >= 1; len--) {
    const left = words.slice(0, len).join(" ").toLowerCase();
    const right = words.slice(len, len * 2).join(" ").toLowerCase();
    if (left === right) {
      return collapseDuplicateLeadingTokens([...words.slice(0, len), ...words.slice(len * 2)].join(" "));
    }
  }

  return words.join(" ");
}

function deduplicateDashTitle(body: string): string {
  const dashMatch = body.match(/^(.*?)\s+[—–-]\s+(.*)$/);
  if (!dashMatch) {
    return collapseDuplicateLeadingTokens(body);
  }

  const rawLeft = collapseDuplicateLeadingTokens(dashMatch[1]);
  let rawRight = collapseDuplicateLeadingTokens(dashMatch[2]);

  // If RHS starts with LHS (e.g. "ServiceNow AI Platform" before "Unsafe Reflection Vulnerability"), strip duplicate prefix
  const leftLower = rawLeft.toLowerCase();
  const rightLower = rawRight.toLowerCase();
  if (leftLower && rightLower.startsWith(leftLower + " ")) {
    rawRight = rawRight.slice(rawLeft.length).trim();
  } else {
    // Also strip leading repeated vendor token from RHS if LHS starts with that token (e.g. "ServiceNow ... — ServiceNow AI Platform ...")
    const leftTokens = rawLeft.split(/\s+/);
    if (leftTokens.length >= 1) {
      const firstTok = leftTokens[0].toLowerCase();
      if (firstTok.length >= 3 && rightLower.startsWith(firstTok + " ") && leftTokens.length > 1) {
        const stripped = rawRight.slice(firstTok.length).trim();
        if (stripped.length >= 8) {
          // Only strip if the full product prefix wasn't already removed above; keep full product if needed
        }
      }
    }
  }

  if (!rawLeft) return rawRight;
  if (!rawRight) return rawLeft;
  if (rawLeft.toLowerCase() === rawRight.toLowerCase()) return rawLeft;
  return `${rawLeft} — ${rawRight}`;
}

/**
 * Normalizes alert titles without mid-word truncation and collapses duplicated
 * vendor/product strings (e.g. CISA KEV "ServiceNow ServiceNow AI Platform — ServiceNow AI Platform ...").
 */
export function normalizeAlertTitle(
  rawTitle: unknown,
  opts?: { prefix?: string }
): string {
  const clean = sanitizeWebhookText(rawTitle, 320).replace(/\s+/g, " ").trim();
  if (!clean) return "CyberShield Security Alert";

  const colonIdx = clean.indexOf(": ");
  if (colonIdx > 0 && colonIdx <= 32) {
    const leadingPrefix = clean.slice(0, colonIdx).trim();
    const rest = clean.slice(colonIdx + 2).trim();
    const normalizedRest = deduplicateDashTitle(rest);
    const prefix = opts?.prefix ? opts.prefix.replace(/:\s*$/, "") : leadingPrefix;
    return `${prefix}: ${normalizedRest}`.trim();
  }

  const normalized = deduplicateDashTitle(clean);
  if (opts?.prefix) {
    return `${opts.prefix.replace(/:\s*$/, "")}: ${normalized}`.trim();
  }
  return normalized;
}

export function normalizeSourceLabel(rawSource: unknown): string {
  const raw = sanitizeWebhookText(rawSource, 80);
  const upper = raw.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  if (!upper) return "SYSTEM";
  if (upper.includes("LIVE_FEED") || upper === "FEED_PIPELINE") return "LIVE_FEED_PIPELINE";
  if (upper.includes("PHISHING_DETECTION") || upper.includes("PHISHING_ANALYZER") || upper.includes("GUARD_EXTENSION") || upper.includes("QUICK_SCAN")) {
    if (upper.includes("EMAIL")) return "EMAIL_PHISHING";
    if (upper.includes("MALWARE")) return "MALWARE_FORENSICS";
    return "PHISHING_DETECTION";
  }
  if (upper.includes("EMAIL")) return "EMAIL_PHISHING";
  if (upper.includes("MALWARE")) return "MALWARE_FORENSICS";
  if (upper.includes("NETWORK") || upper.includes("TELEMETRY")) return "NETWORK_TELEMETRY";
  if (upper.includes("TEST") || upper.includes("INTEGRATION")) return "SYSTEM_TEST";
  return raw;
}

export function inferRouteTarget(source: string, eventType: string): AlertRouteTarget {
  const combined = `${source} ${eventType}`.toUpperCase();
  if (combined.includes("EMAIL")) return "emailPhishing";
  if (combined.includes("MALWARE") || combined.includes("HASH")) return "malware";
  if (combined.includes("NETWORK") || combined.includes("EGRESS") || combined.includes("PORT") || combined.includes("TOR")) {
    return "network";
  }
  if (combined.includes("PHISH") || combined.includes("URL")) return "phishing";
  if (combined.includes("FEED") || combined.includes("CVE") || combined.includes("IOC") || combined.includes("THREAT")) {
    return "threatIntel";
  }
  return "dashboard";
}

export function computeAlertFingerprint(input: {
  source: string;
  eventType: string;
  indicator?: string;
  cveId?: string;
  title?: string;
}): string {
  const src = normalizeSourceLabel(input.source);
  const evt = sanitizeWebhookText(input.eventType || "ALERT", 64).toUpperCase();
  const key = sanitizeWebhookText(
    input.cveId || input.indicator || input.title || "general",
    180
  )
    .toLowerCase()
    .replace(/\s+/g, " ");
  const digest = crypto.createHash("sha1").update(`${src}|${evt}|${key}`).digest("hex").slice(0, 14);
  return `fp_${digest}`;
}

export function normalizeAlertRecord(raw: any): NormalizedAlert {
  const createdAt =
    typeof raw?.createdAt === "string" && raw.createdAt
      ? raw.createdAt
      : typeof raw?.timestamp === "string" && raw.timestamp
      ? raw.timestamp
      : new Date().toISOString();
  const status = normalizeAlertStatus(raw?.status, Boolean(raw?.acknowledged));
  const acknowledged = status !== "NEW";
  const source = normalizeSourceLabel(raw?.source || raw?.module || "SYSTEM");
  const eventType = sanitizeWebhookText(raw?.eventType || "SECURITY_ALERT", 64).toUpperCase();
  const title = normalizeAlertTitle(raw?.title);
  const description = sanitizeWebhookText(raw?.description ?? raw?.message ?? "", 2000) || title;

  const metadata: AlertMetadata = {
    ...(raw?.metadata && typeof raw.metadata === "object" ? raw.metadata : {}),
  };
  if (!metadata.routeTarget) {
    metadata.routeTarget = inferRouteTarget(source, eventType);
  }
  if (metadata.cveId) {
    metadata.cveId = sanitizeWebhookText(metadata.cveId, 48).toUpperCase();
  }
  if (metadata.indicator) {
    metadata.indicator = sanitizeWebhookText(metadata.indicator, 240);
  }

  const fingerprint =
    typeof raw?.fingerprint === "string" && raw.fingerprint
      ? raw.fingerprint
      : computeAlertFingerprint({
          source,
          eventType,
          cveId: metadata.cveId,
          indicator: metadata.indicator,
          title,
        });

  const notes: AlertNote[] = Array.isArray(raw?.notes)
    ? raw.notes.slice(-50).map((n: any) => ({
        id: String(n?.id || `note_${Date.now()}`),
        author: sanitizeWebhookText(n?.author || "analyst", 120),
        text: sanitizeWebhookText(n?.text || "", 1000),
        createdAt: typeof n?.createdAt === "string" ? n.createdAt : createdAt,
      }))
    : [];

  const evidenceRefs: AlertEvidenceReference[] = Array.isArray(raw?.evidenceRefs)
    ? raw.evidenceRefs.slice(-40).map((e: any) => ({
        id: String(e?.id || `ev_${Date.now()}_${Math.random().toString(36).slice(2, 5)}`),
        type: VALID_EVIDENCE_TYPES.has(String(e?.type || "").toUpperCase() as EvidenceRefType)
          ? (String(e.type).toUpperCase() as EvidenceRefType)
          : "OTHER",
        value: sanitizeWebhookText(e?.value || "", 320),
        note: e?.note ? sanitizeWebhookText(e.note, 280) : undefined,
        addedBy: sanitizeWebhookText(e?.addedBy || "analyst", 120),
        addedAt: typeof e?.addedAt === "string" ? e.addedAt : createdAt,
      }))
    : [];

  const severity = normalizeAlertSeverity(raw?.severity);
  const timeline: IncidentTimelineEntry[] =
    Array.isArray(raw?.timeline) && raw.timeline.length > 0
      ? raw.timeline.slice(-100).map((t: any) => ({
          id: String(t?.id || `tl_${Date.now()}_${Math.random().toString(36).slice(2, 5)}`),
          type: (t?.type || "ALERT_GENERATED") as IncidentTimelineEventType,
          actor: sanitizeWebhookText(t?.actor || "system", 120),
          actorRole: t?.actorRole ? sanitizeWebhookText(t.actorRole, 40) : undefined,
          summary: sanitizeWebhookText(t?.summary || "Security event recorded", 280),
          detail: t?.detail ? sanitizeWebhookText(t.detail, 600) : undefined,
          timestamp: typeof t?.timestamp === "string" ? t.timestamp : createdAt,
        }))
      : [
          {
            id: `tl_${Date.now()}_init1`,
            type: "INCIDENT_CREATED",
            actor: "system",
            actorRole: "SYSTEM",
            summary: `Incident opened from ${source} (${severity})`,
            detail: title,
            timestamp: createdAt,
          },
          {
            id: `tl_${Date.now()}_init2`,
            type: "ALERT_GENERATED",
            actor: "system",
            actorRole: "SYSTEM",
            summary: `Alert generated (${eventType})`,
            timestamp: createdAt,
          },
        ];

  return {
    id: String(raw?.id || `alt_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`),
    eventType,
    severity,
    status,
    acknowledged,
    title,
    description,
    message: description,
    source,
    fingerprint,
    occurrenceCount:
      typeof raw?.occurrenceCount === "number" && raw.occurrenceCount >= 1
        ? Math.floor(raw.occurrenceCount)
        : 1,
    firstSeenAt: typeof raw?.firstSeenAt === "string" ? raw.firstSeenAt : createdAt,
    lastSeenAt: typeof raw?.lastSeenAt === "string" ? raw.lastSeenAt : createdAt,
    createdAt,
    updatedAt: typeof raw?.updatedAt === "string" ? raw.updatedAt : createdAt,
    assignee: raw?.assignee ? sanitizeWebhookText(raw.assignee, 160) : undefined,
    assignedBy: raw?.assignedBy ? sanitizeWebhookText(raw.assignedBy, 160) : undefined,
    assignedAt: typeof raw?.assignedAt === "string" ? raw.assignedAt : undefined,
    acknowledgedBy: raw?.acknowledgedBy ? sanitizeWebhookText(raw.acknowledgedBy, 120) : undefined,
    acknowledgedAt: typeof raw?.acknowledgedAt === "string" ? raw.acknowledgedAt : undefined,
    resolvedBy: raw?.resolvedBy ? sanitizeWebhookText(raw.resolvedBy, 120) : undefined,
    resolvedAt: typeof raw?.resolvedAt === "string" ? raw.resolvedAt : undefined,
    resolutionReason: raw?.resolutionReason ? sanitizeWebhookText(raw.resolutionReason, 400) : undefined,
    webhookStatus: raw?.webhookStatus || "disabled",
    webhookError: raw?.webhookError ? sanitizeWebhookText(raw.webhookError, 200) : undefined,
    notes,
    evidenceRefs,
    timeline,
    metadata,
  };
}

export class AlertManager {
  private readonly alerts: NormalizedAlert[] = [];
  private readonly auditLog: SocAuditEntry[] = [];
  private readonly webhookService: WebhookService;
  private readonly scanDedupeWindowMs: number;
  private readonly feedDedupeWindowMs: number;
  private lastUpdated: string = new Date().toISOString();

  constructor(opts: {
    webhookService: WebhookService;
    initialAlerts?: any[];
    scanDedupeWindowMs?: number;
    feedDedupeWindowMs?: number;
  }) {
    this.webhookService = opts.webhookService;
    this.scanDedupeWindowMs = opts.scanDedupeWindowMs ?? DEFAULT_SCAN_DEDUPE_MS;
    this.feedDedupeWindowMs = opts.feedDedupeWindowMs ?? DEFAULT_FEED_DEDUPE_MS;
    if (Array.isArray(opts.initialAlerts)) {
      for (const item of opts.initialAlerts) {
        this.alerts.push(normalizeAlertRecord(item));
      }
    }
  }

  public addAudit(actor: string, action: string, summary: string, targetId?: string): void {
    const cleanActor = sanitizeWebhookText(actor, 120);
    const cleanAction = sanitizeWebhookText(action, 64);
    const cleanTarget = targetId ? sanitizeWebhookText(targetId, 80) : undefined;
    const cleanSummary = sanitizeWebhookText(summary, 280);
    const timestamp = new Date().toISOString();
    this.auditLog.unshift({
      id: `audit_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      actor: cleanActor,
      action: cleanAction,
      targetId: cleanTarget,
      summary: cleanSummary,
      timestamp,
    });
    if (this.auditLog.length > MAX_AUDIT_ENTRIES) {
      this.auditLog.length = MAX_AUDIT_ENTRIES;
    }
    auditLogService.record({
      actor: cleanActor,
      service: cleanAction.toUpperCase().includes("WEBHOOK") ? "WEBHOOKS" : "ALERTS",
      action: cleanAction,
      severity: cleanAction.includes("DELETE") ? "HIGH" : "INFO",
      targetId: cleanTarget,
      summary: cleanSummary,
      timestamp,
    });
  }

  public getAuditLog(limit = 50): SocAuditEntry[] {
    return this.auditLog.slice(0, Math.min(Math.max(1, limit), MAX_AUDIT_ENTRIES));
  }

  public getAllRaw(): NormalizedAlert[] {
    return this.alerts;
  }

  public getCounts(list: NormalizedAlert[] = this.alerts): AlertCounts {
    const bySeverity: Record<AlertSeverityLevel, number> = {
      LOW: 0,
      MEDIUM: 0,
      HIGH: 0,
      CRITICAL: 0,
    };
    const sourcesSet = new Set<string>();
    let unacknowledged = 0;
    let acknowledged = 0;
    let investigating = 0;
    let resolved = 0;
    let falsePositive = 0;

    for (const a of list) {
      bySeverity[a.severity] = (bySeverity[a.severity] || 0) + 1;
      if (a.source) sourcesSet.add(a.source);
      if (a.status === "NEW") unacknowledged++;
      else if (a.status === "ACKNOWLEDGED") acknowledged++;
      else if (a.status === "INVESTIGATING") investigating++;
      else if (a.status === "RESOLVED") resolved++;
      else if (a.status === "FALSE_POSITIVE") falsePositive++;
    }

    return {
      total: list.length,
      unacknowledged,
      acknowledged,
      investigating,
      resolved,
      falsePositive,
      bySeverity,
      sources: Array.from(sourcesSet).sort(),
    };
  }

  private pushTimelineEvent(
    alert: NormalizedAlert,
    event: Omit<IncidentTimelineEntry, "id" | "timestamp"> & { timestamp?: string }
  ): IncidentTimelineEntry {
    const entry: IncidentTimelineEntry = {
      id: `tl_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      type: event.type,
      actor: sanitizeWebhookText(event.actor || "system", 120),
      actorRole: event.actorRole ? sanitizeWebhookText(event.actorRole, 40) : undefined,
      summary: sanitizeWebhookText(event.summary, 280),
      detail: event.detail ? sanitizeWebhookText(event.detail, 600) : undefined,
      timestamp: event.timestamp || new Date().toISOString(),
    };
    alert.timeline.push(entry);
    if (alert.timeline.length > 100) {
      alert.timeline = alert.timeline.slice(-100);
    }
    return entry;
  }

  private sanitizeForGuest(alert: NormalizedAlert): NormalizedAlert {
    // Redact internal hostnames or local operator emails in guest view
    const redactHost = (text: string) =>
      text.replace(/\b(?:Workstation|DESKTOP|LAPTOP|WIN)-[A-Z0-9_-]{3,20}\b/gi, "[REDACTED-HOST]");
    return {
      ...alert,
      source: redactHost(alert.source),
      description: redactHost(alert.description),
      message: redactHost(alert.message),
      assignee: alert.assignee ? "Assigned SOC Operator" : undefined,
      assignedBy: alert.assignedBy ? "SOC Admin" : undefined,
      acknowledgedBy: alert.acknowledgedBy ? "SOC Analyst" : undefined,
      resolvedBy: alert.resolvedBy ? "SOC Analyst" : undefined,
      notes: [], // Analyst internal notes withheld from unauthenticated guests
      evidenceRefs: [],
      timeline: alert.timeline.slice(0, 2).map((t) => ({
        ...t,
        actor: "system",
        detail: undefined,
      })),
    };
  }

  public queryAlerts(opts: {
    status?: string;
    severity?: string;
    source?: string;
    q?: string;
    limit?: number;
    role: "guest" | "viewer" | "analyst" | "admin";
  }): { alerts: NormalizedAlert[]; counts: AlertCounts; lastUpdated: string } {
    const counts = this.getCounts();
    let rows = this.alerts;

    const statusFilter = String(opts.status || "").toUpperCase().trim();
    if (statusFilter && statusFilter !== "ALL") {
      if (statusFilter === "UNACKNOWLEDGED" || statusFilter === "NEW") {
        rows = rows.filter((a) => a.status === "NEW");
      } else {
        rows = rows.filter((a) => a.status === statusFilter);
      }
    }

    const sevFilter = String(opts.severity || "").toUpperCase().trim();
    if (sevFilter && sevFilter !== "ALL") {
      rows = rows.filter((a) => a.severity === sevFilter);
    }

    const srcFilter = String(opts.source || "").trim();
    if (srcFilter && srcFilter.toUpperCase() !== "ALL") {
      rows = rows.filter((a) => a.source.toLowerCase() === srcFilter.toLowerCase());
    }

    const q = String(opts.q || "").trim().toLowerCase();
    if (q) {
      rows = rows.filter((a) => {
        const hay = [
          a.id,
          a.title,
          a.description,
          a.source,
          a.eventType,
          a.metadata?.cveId || "",
          a.metadata?.indicator || "",
        ]
          .join(" ")
          .toLowerCase();
        return hay.includes(q);
      });
    }

    const limit = Math.min(Math.max(1, Number(opts.limit) || 100), 200);
    const sliced = rows.slice(0, limit);
    const output = opts.role === "guest" ? sliced.map((a) => this.sanitizeForGuest(a)) : sliced;

    return {
      alerts: output,
      counts,
      lastUpdated: this.lastUpdated,
    };
  }

  public ingestAlert(
    rawInput: Partial<NormalizedAlert> & { title: string; eventType: string; source: string },
    opts: { dispatchWebhook?: boolean } = {}
  ): { alert: NormalizedAlert; deduplicated: boolean } {
    const normalized = normalizeAlertRecord(rawInput);
    const nowIso = new Date().toISOString();
    const isFeedAlert =
      normalized.eventType.includes("FEED") ||
      normalized.source === "LIVE_FEED_PIPELINE" ||
      Boolean(normalized.metadata?.cveId);
    const windowMs = isFeedAlert ? this.feedDedupeWindowMs : this.scanDedupeWindowMs;

    const existing = this.alerts.find((a) => {
      if (a.fingerprint !== normalized.fingerprint) return false;
      if (a.status !== "NEW" && a.status !== "INVESTIGATING") return false;
      const lastMs = Date.parse(a.lastSeenAt || a.createdAt) || 0;
      return Date.now() - lastMs <= windowMs;
    });

    if (existing) {
      existing.occurrenceCount += 1;
      existing.lastSeenAt = nowIso;
      existing.updatedAt = nowIso;
      if (getSeverityRank(normalized.severity) > getSeverityRank(existing.severity)) {
        existing.severity = normalized.severity;
      }
      if (normalized.description && normalized.description !== existing.description) {
        existing.description = normalized.description;
        existing.message = normalized.description;
      }
      this.lastUpdated = nowIso;

      if (opts.dispatchWebhook !== false) {
        void this.webhookService.dispatchAlert(existing, { isDeduplicated: true }).catch(() => {});
      }
      return { alert: existing, deduplicated: true };
    }

    normalized.webhookStatus =
      opts.dispatchWebhook === false ? normalized.webhookStatus : "pending";
    this.alerts.unshift(normalized);
    if (this.alerts.length > MAX_ALERTS) {
      this.alerts.length = MAX_ALERTS;
    }
    this.lastUpdated = nowIso;

    if (opts.dispatchWebhook !== false) {
      void this.webhookService
        .dispatchAlert(normalized, { isDeduplicated: false })
        .then((outcome) => {
          normalized.webhookStatus = outcome;
        })
        .catch(() => {
          normalized.webhookStatus = "failed";
        });
    }

    return { alert: normalized, deduplicated: false };
  }

  public assignAlert(
    id: string,
    input: { assignee: string; actorEmail: string; actorRole?: string }
  ): { alert: NormalizedAlert; counts: AlertCounts } {
    const alert = this.alerts.find((a) => a.id === id);
    if (!alert) {
      throw Object.assign(new Error("Alert not found."), { statusCode: 404 });
    }
    const cleanAssignee = sanitizeWebhookText(input.assignee, 160).toLowerCase();
    if (!cleanAssignee || cleanAssignee.length < 2) {
      throw Object.assign(new Error("Valid analyst email or identifier is required for assignment."), {
        statusCode: 400,
      });
    }

    const prevAssignee = alert.assignee;
    const nowIso = new Date().toISOString();
    alert.assignee = cleanAssignee;
    alert.assignedBy = sanitizeWebhookText(input.actorEmail, 160);
    alert.assignedAt = nowIso;
    alert.updatedAt = nowIso;

    const actionWord = prevAssignee && prevAssignee !== cleanAssignee ? "Reassigned" : "Assigned";
    this.pushTimelineEvent(alert, {
      type: "ANALYST_ASSIGNED",
      actor: input.actorEmail,
      actorRole: input.actorRole || "SOC_ANALYST",
      summary: prevAssignee
        ? `${actionWord} from ${prevAssignee} to ${cleanAssignee}`
        : `Assigned to ${cleanAssignee}`,
      timestamp: nowIso,
    });

    this.addAudit(
      input.actorEmail,
      prevAssignee ? "ALERT_REASSIGNED" : "ALERT_ASSIGNED",
      `${actionWord} ${alert.id} -> ${cleanAssignee}`,
      alert.id
    );
    this.lastUpdated = nowIso;
    return { alert, counts: this.getCounts() };
  }

  public addEvidence(
    id: string,
    input: { type?: unknown; value: unknown; note?: unknown; actorEmail: string; actorRole?: string }
  ): { alert: NormalizedAlert; evidence: AlertEvidenceReference; counts: AlertCounts } {
    const alert = this.alerts.find((a) => a.id === id);
    if (!alert) {
      throw Object.assign(new Error("Alert not found."), { statusCode: 404 });
    }
    const rawType = String(input.type || "OTHER").toUpperCase().trim() as EvidenceRefType;
    const evType: EvidenceRefType = VALID_EVIDENCE_TYPES.has(rawType) ? rawType : "OTHER";
    const value = sanitizeWebhookText(input.value, 320);
    if (!value) {
      throw Object.assign(new Error("Evidence indicator or artifact value cannot be empty."), { statusCode: 400 });
    }
    const note = input.note ? sanitizeWebhookText(input.note, 280) : undefined;
    const nowIso = new Date().toISOString();

    const evidence: AlertEvidenceReference = {
      id: `ev_${Date.now()}_${Math.random().toString(36).slice(2, 5)}`,
      type: evType,
      value,
      note,
      addedBy: input.actorEmail,
      addedAt: nowIso,
    };
    alert.evidenceRefs.push(evidence);
    if (alert.evidenceRefs.length > 40) {
      alert.evidenceRefs = alert.evidenceRefs.slice(-40);
    }
    alert.updatedAt = nowIso;

    this.pushTimelineEvent(alert, {
      type: "EVIDENCE_ADDED",
      actor: input.actorEmail,
      actorRole: input.actorRole || "SOC_ANALYST",
      summary: `Attached ${evType} evidence: ${value.slice(0, 80)}`,
      detail: note,
      timestamp: nowIso,
    });
    this.addAudit(
      input.actorEmail,
      "ALERT_EVIDENCE_ADDED",
      `Attached ${evType} evidence to ${alert.id}`,
      alert.id
    );
    this.lastUpdated = nowIso;
    return { alert, evidence, counts: this.getCounts() };
  }

  public recordAiExplanation(
    id: string,
    input: { actorEmail: string; actorRole?: string; source: string; model: string }
  ): NormalizedAlert | null {
    const alert = this.alerts.find((a) => a.id === id);
    if (!alert) return null;
    const nowIso = new Date().toISOString();
    alert.updatedAt = nowIso;
    this.pushTimelineEvent(alert, {
      type: "AI_EXPLAINED",
      actor: input.actorEmail,
      actorRole: input.actorRole || "SOC_ANALYST",
      summary: `Generated ${input.source} triage brief (${input.model})`,
      timestamp: nowIso,
    });
    this.lastUpdated = nowIso;
    return alert;
  }

  public getTimeline(id: string): IncidentTimelineEntry[] {
    const alert = this.alerts.find((a) => a.id === id);
    if (!alert) {
      throw Object.assign(new Error("Alert not found."), { statusCode: 404 });
    }
    return [...alert.timeline];
  }

  public transitionAlert(
    id: string,
    patch: {
      status?: unknown;
      severity?: unknown;
      resolutionReason?: unknown;
      assignee?: unknown;
      note?: unknown;
      actorEmail: string;
      actorRole?: string;
    }
  ): { alert: NormalizedAlert; counts: AlertCounts } {
    const alert = this.alerts.find((a) => a.id === id);
    if (!alert) {
      throw Object.assign(new Error("Alert not found."), { statusCode: 404 });
    }

    const nowIso = new Date().toISOString();

    if (patch.assignee !== undefined && String(patch.assignee).trim()) {
      this.assignAlert(id, {
        assignee: String(patch.assignee),
        actorEmail: patch.actorEmail,
        actorRole: patch.actorRole,
      });
    }

    if (patch.severity !== undefined) {
      const upperSev = String(patch.severity).toUpperCase().trim();
      if (!["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(upperSev)) {
        throw Object.assign(new Error(`Invalid alert severity "${String(patch.severity)}".`), {
          statusCode: 400,
        });
      }
      const nextSev = normalizeAlertSeverity(upperSev);
      if (nextSev !== alert.severity) {
        const prevSev = alert.severity;
        alert.severity = nextSev;
        alert.updatedAt = nowIso;
        this.pushTimelineEvent(alert, {
          type: "SEVERITY_CHANGED",
          actor: patch.actorEmail,
          actorRole: patch.actorRole || "SOC_ANALYST",
          summary: `Severity adjusted ${prevSev} -> ${nextSev}`,
          timestamp: nowIso,
        });
        this.addAudit(
          patch.actorEmail,
          "ALERT_SEVERITY_CHANGED",
          `${alert.id} (${prevSev} -> ${nextSev})`,
          alert.id
        );
      }
    }

    const cleanResolutionReason =
      patch.resolutionReason !== undefined
        ? sanitizeWebhookText(patch.resolutionReason, 400)
        : undefined;

    if (patch.status !== undefined) {
      const upper = String(patch.status).toUpperCase().trim() as AlertLifecycleStatus;
      if (!VALID_STATUSES.has(upper)) {
        throw Object.assign(new Error(`Invalid alert status "${String(patch.status)}".`), {
          statusCode: 400,
        });
      }
      const prevStatus = alert.status;
      alert.status = upper;
      alert.acknowledged = upper !== "NEW";
      alert.updatedAt = nowIso;

      if (upper === "NEW") {
        alert.acknowledgedBy = undefined;
        alert.acknowledgedAt = undefined;
        alert.resolvedBy = undefined;
        alert.resolvedAt = undefined;
        alert.resolutionReason = undefined;
      } else if (upper === "ACKNOWLEDGED" || upper === "INVESTIGATING") {
        if (!alert.acknowledgedBy) alert.acknowledgedBy = patch.actorEmail;
        if (!alert.acknowledgedAt) alert.acknowledgedAt = nowIso;
        alert.resolvedBy = undefined;
        alert.resolvedAt = undefined;
        alert.resolutionReason = undefined;
      } else if (upper === "RESOLVED" || upper === "FALSE_POSITIVE") {
        if (!alert.acknowledgedBy) alert.acknowledgedBy = patch.actorEmail;
        if (!alert.acknowledgedAt) alert.acknowledgedAt = nowIso;
        alert.resolvedBy = patch.actorEmail;
        alert.resolvedAt = nowIso;
        if (cleanResolutionReason) {
          alert.resolutionReason = cleanResolutionReason;
        }
      }

      if (upper === "INVESTIGATING" && prevStatus !== "INVESTIGATING") {
        this.pushTimelineEvent(alert, {
          type: "INVESTIGATION_STARTED",
          actor: patch.actorEmail,
          actorRole: patch.actorRole || "SOC_ANALYST",
          summary: `Investigation started by ${patch.actorEmail}`,
          timestamp: nowIso,
        });
      }

      if (upper === "RESOLVED" || upper === "FALSE_POSITIVE") {
        this.pushTimelineEvent(alert, {
          type: "INCIDENT_RESOLVED",
          actor: patch.actorEmail,
          actorRole: patch.actorRole || "SOC_ANALYST",
          summary:
            upper === "FALSE_POSITIVE"
              ? "Closed as False Positive"
              : "Incident marked Resolved",
          detail: cleanResolutionReason || alert.resolutionReason,
          timestamp: nowIso,
        });
      } else if (prevStatus !== upper) {
        this.pushTimelineEvent(alert, {
          type: "STATUS_CHANGED",
          actor: patch.actorEmail,
          actorRole: patch.actorRole || "SOC_ANALYST",
          summary: `Status changed ${prevStatus} -> ${upper}`,
          timestamp: nowIso,
        });
      }

      this.addAudit(
        patch.actorEmail,
        "ALERT_STATUS_CHANGED",
        `${alert.id} (${prevStatus} -> ${upper})${cleanResolutionReason ? ` — ${cleanResolutionReason}` : ""}`,
        alert.id
      );
    } else if (cleanResolutionReason) {
      alert.resolutionReason = cleanResolutionReason;
      alert.updatedAt = nowIso;
    }

    if (patch.note !== undefined) {
      const cleanNote = sanitizeWebhookText(patch.note, 1000);
      if (!cleanNote) {
        throw Object.assign(new Error("Analyst note cannot be empty."), { statusCode: 400 });
      }
      alert.notes.push({
        id: `note_${Date.now()}_${Math.random().toString(36).slice(2, 5)}`,
        author: patch.actorEmail,
        text: cleanNote,
        createdAt: nowIso,
      });
      if (alert.notes.length > 50) {
        alert.notes = alert.notes.slice(-50);
      }
      alert.updatedAt = nowIso;
      this.pushTimelineEvent(alert, {
        type: "NOTE_ADDED",
        actor: patch.actorEmail,
        actorRole: patch.actorRole || "SOC_ANALYST",
        summary: `Analyst note added`,
        detail: cleanNote,
        timestamp: nowIso,
      });
      this.addAudit(patch.actorEmail, "ALERT_NOTE_ADDED", `Added analyst note to ${alert.id}`, alert.id);
    }

    this.lastUpdated = nowIso;
    return { alert, counts: this.getCounts() };
  }

  public bulkAcknowledge(
    ids: unknown,
    actorEmail: string
  ): { updatedCount: number; updatedIds: string[]; counts: AlertCounts } {
    if (!Array.isArray(ids) || ids.length === 0) {
      throw Object.assign(new Error("An array of alert IDs is required."), { statusCode: 400 });
    }
    if (ids.length > 200) {
      throw Object.assign(new Error("Cannot bulk-acknowledge more than 200 alerts at once."), {
        statusCode: 400,
      });
    }

    const idSet = new Set(ids.map((x) => String(x || "").trim()).filter(Boolean));
    const nowIso = new Date().toISOString();
    const updatedIds: string[] = [];

    for (const alert of this.alerts) {
      if (idSet.has(alert.id) && alert.status === "NEW") {
        alert.status = "ACKNOWLEDGED";
        alert.acknowledged = true;
        alert.acknowledgedBy = actorEmail;
        alert.acknowledgedAt = nowIso;
        alert.updatedAt = nowIso;
        updatedIds.push(alert.id);
      }
    }

    if (updatedIds.length > 0) {
      this.lastUpdated = nowIso;
      this.addAudit(
        actorEmail,
        "BULK_ACKNOWLEDGE",
        `Bulk acknowledged ${updatedIds.length} alert(s)`
      );
    }

    return {
      updatedCount: updatedIds.length,
      updatedIds,
      counts: this.getCounts(),
    };
  }

  public deleteAlert(id: string, actorEmail: string): { id: string; counts: AlertCounts } {
    const idx = this.alerts.findIndex((a) => a.id === id);
    if (idx === -1) {
      throw Object.assign(new Error("Alert not found."), { statusCode: 404 });
    }
    this.alerts.splice(idx, 1);
    this.lastUpdated = new Date().toISOString();
    this.addAudit(actorEmail, "ALERT_DELETED", `Deleted alert ${id}`, id);
    return { id, counts: this.getCounts() };
  }
}
