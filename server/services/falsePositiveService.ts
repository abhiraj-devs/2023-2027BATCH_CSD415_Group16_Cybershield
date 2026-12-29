import fs from "fs";
import path from "path";
import { auditLogService } from "./auditLogService";
import { sanitizeWebhookText } from "./webhookService";

export type FalsePositiveReviewStatus =
  | "PENDING_REVIEW"
  | "CONFIRMED_FALSE_POSITIVE"
  | "REJECTED_MALICIOUS"
  | "NEEDS_MORE_EVIDENCE";

export type DetailedPhishingClassification =
  | "MALICIOUS"
  | "SUSPICIOUS"
  | "BENIGN"
  | "INCONCLUSIVE";

export interface FalsePositiveReport {
  id: string;
  scanId: string;
  url: string;
  reportedClassification: string;
  detailedClassification: DetailedPhishingClassification;
  combinedScore: number;
  reportedBy: string;
  reportedReason: string;
  engineComparison: {
    cloudProbability: number;
    cloudStatus: string;
    localRfProbability: number;
    heuristicScore: number;
    detectionReasons: string[];
  };
  status: FalsePositiveReviewStatus;
  quarantinedFromTraining: true;
  createdAt: string;
  updatedAt: string;
  reviewedBy?: string;
  reviewedAt?: string;
  analystDecisionNote?: string;
}

const VALID_REVIEW_STATUSES = new Set<FalsePositiveReviewStatus>([
  "PENDING_REVIEW",
  "CONFIRMED_FALSE_POSITIVE",
  "REJECTED_MALICIOUS",
  "NEEDS_MORE_EVIDENCE",
]);

const DEFAULT_FP_PATH = path.resolve(process.cwd(), "data", "false_positives.json");
const MAX_FP_ENTRIES = 300;

export class FalsePositiveService {
  private reports: FalsePositiveReport[] = [];
  private readonly filePath: string;
  private readonly persistOnWrite: boolean;

  constructor(filePath = DEFAULT_FP_PATH, persistOnWrite = true) {
    this.filePath = filePath;
    this.persistOnWrite = persistOnWrite;
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(this.filePath)) return;
      const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      if (Array.isArray(parsed)) {
        this.reports = parsed.slice(0, MAX_FP_ENTRIES);
      }
    } catch {
      this.reports = [];
    }
  }

  public reloadFromDisk(): void {
    this.reports = [];
    this.loadFromDisk();
  }

  public flushSync(): void {
    if (!this.persistOnWrite) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.filePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.reports.slice(0, MAX_FP_ENTRIES), null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Non-fatal persistence safeguard
    }
  }

  public listReports(statusFilter?: string): FalsePositiveReport[] {
    const upper = String(statusFilter || "ALL").toUpperCase().trim();
    const list =
      upper && upper !== "ALL"
        ? this.reports.filter((r) => r.status === upper)
        : this.reports;
    return list.map((r) => ({ ...r }));
  }

  public submitReport(input: {
    scanId?: string;
    url: string;
    reportedClassification?: string;
    detailedClassification?: DetailedPhishingClassification;
    combinedScore?: number;
    reportedBy: string;
    reportedReason: string;
    engineComparison?: Partial<FalsePositiveReport["engineComparison"]>;
  }): FalsePositiveReport {
    const cleanUrl = sanitizeWebhookText(input.url, 512);
    if (!cleanUrl) {
      throw Object.assign(new Error("Target URL is required to report a false positive."), {
        statusCode: 400,
      });
    }
    const cleanReason = sanitizeWebhookText(input.reportedReason, 600);
    if (!cleanReason || cleanReason.length < 4) {
      throw Object.assign(new Error("An explanation is required when reporting a false positive."), {
        statusCode: 400,
      });
    }

    const now = new Date().toISOString();
    const report: FalsePositiveReport = {
      id: `fp_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      scanId: sanitizeWebhookText(input.scanId || `scan_${Date.now()}`, 80),
      url: cleanUrl,
      reportedClassification: sanitizeWebhookText(input.reportedClassification || "PHISHING", 40),
      detailedClassification: input.detailedClassification || "MALICIOUS",
      combinedScore: Math.max(0, Math.min(100, Number(input.combinedScore || 0))),
      reportedBy: sanitizeWebhookText(input.reportedBy, 160),
      reportedReason: cleanReason,
      engineComparison: {
        cloudProbability: Number(input.engineComparison?.cloudProbability || 0),
        cloudStatus: sanitizeWebhookText(input.engineComparison?.cloudStatus || "UNKNOWN", 40),
        localRfProbability: Number(input.engineComparison?.localRfProbability || 0),
        heuristicScore: Number(input.engineComparison?.heuristicScore || 0),
        detectionReasons: Array.isArray(input.engineComparison?.detectionReasons)
          ? input.engineComparison!.detectionReasons.slice(0, 10).map((s) => sanitizeWebhookText(s, 180))
          : [],
      },
      status: "PENDING_REVIEW",
      quarantinedFromTraining: true,
      createdAt: now,
      updatedAt: now,
    };

    this.reports.unshift(report);
    if (this.reports.length > MAX_FP_ENTRIES) {
      this.reports.length = MAX_FP_ENTRIES;
    }
    this.flushSync();

    auditLogService.record({
      actor: report.reportedBy,
      service: "PHISHING",
      action: "FALSE_POSITIVE_REPORTED",
      severity: "MEDIUM",
      targetId: report.id,
      summary: `Quarantined false-positive report for ${cleanUrl.slice(0, 120)} (never auto-retrained)`,
    });

    return { ...report };
  }

  public reviewReport(
    id: string,
    input: {
      status: unknown;
      analystDecisionNote?: string;
      reviewerEmail: string;
      reviewerRole?: string;
    }
  ): FalsePositiveReport {
    const report = this.reports.find((r) => r.id === id);
    if (!report) {
      throw Object.assign(new Error("False-positive report not found."), { statusCode: 404 });
    }
    const nextStatus = String(input.status || "").toUpperCase().trim() as FalsePositiveReviewStatus;
    if (!VALID_REVIEW_STATUSES.has(nextStatus)) {
      throw Object.assign(new Error(`Invalid review status "${String(input.status)}".`), {
        statusCode: 400,
      });
    }

    const now = new Date().toISOString();
    report.status = nextStatus;
    report.reviewedBy = sanitizeWebhookText(input.reviewerEmail, 160);
    report.reviewedAt = now;
    report.updatedAt = now;
    if (input.analystDecisionNote !== undefined) {
      report.analystDecisionNote = sanitizeWebhookText(input.analystDecisionNote, 600);
    }
    report.quarantinedFromTraining = true; // Never automatically alters training corpus
    this.flushSync();

    auditLogService.record({
      actor: input.reviewerEmail,
      actorRole: input.reviewerRole,
      service: "PHISHING",
      action: "FALSE_POSITIVE_REVIEWED",
      severity: "INFO",
      targetId: report.id,
      summary: `Reviewed false-positive ${report.id} -> ${nextStatus} (${report.url.slice(0, 80)})`,
    });

    return { ...report };
  }

  public getStats() {
    let pending = 0;
    let confirmed = 0;
    let rejected = 0;
    let needsEvidence = 0;
    for (const r of this.reports) {
      if (r.status === "PENDING_REVIEW") pending++;
      else if (r.status === "CONFIRMED_FALSE_POSITIVE") confirmed++;
      else if (r.status === "REJECTED_MALICIOUS") rejected++;
      else needsEvidence++;
    }
    return {
      total: this.reports.length,
      pending,
      confirmed,
      rejected,
      needsEvidence,
      quarantinedFromAutoTraining: true,
    };
  }
}

export const falsePositiveService = new FalsePositiveService();
