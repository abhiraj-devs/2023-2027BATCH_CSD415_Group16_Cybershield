import crypto from "crypto";
import fs from "fs";
import path from "path";
import JSZip from "jszip";
import { auditLogService } from "./auditLogService";

export type BackupTriggerType = "MANUAL" | "PRE_RESTORE";

export interface BackupFileEntry {
  filename: string;
  sha256: string;
  sizeBytes: number;
  recordCount: number;
}

export interface BackupManifest {
  backupId: string;
  createdAt: string;
  createdBy: string;
  triggerType: BackupTriggerType;
  storageMode: "LOCAL_DISK";
  secretsExcluded: boolean;
  redactedFields: string[];
  fileCount: number;
  totalBytes: number;
  files: BackupFileEntry[];
  manifestSha256: string;
  hmacSigned: boolean;
  manifestHmac?: string;
}

export interface BackupVerificationResult {
  backupId: string;
  valid: boolean;
  checkedAt: string;
  manifestIntegrityOk: boolean;
  hmacValid: boolean | null;
  verifiedFiles: string[];
  mismatchedFiles: string[];
  missingFiles: string[];
  unexpectedFiles: string[];
}

export interface BackupRestoreFileDiff {
  filename: string;
  snapshotCount: number;
  liveCount: number;
  deltaCount: number;
  snapshotSha256: string;
  liveSha256: string | null;
  changed: boolean;
  summary: string;
}

export interface BackupRestorePreview {
  backupId: string;
  valid: boolean;
  createdAt: string;
  triggerType: BackupTriggerType;
  expectedConfirmToken: string;
  secretsExcluded: boolean;
  fileDiffs: BackupRestoreFileDiff[];
  warnings: string[];
}

const DEFAULT_DATA_DIR = path.resolve(process.cwd(), "data");
const DEFAULT_MAX_BACKUPS = 10;
const SAFE_BACKUP_ID_RE = /^bkp_[A-Za-z0-9TZ_-]{8,80}$/;

const CRITICAL_FILES = [
  "scan_history.json",
  "audit_logs.json",
  "users_roles.json",
  "false_positives.json",
  "soc_alerts_store.json",
  "ml_eval_history.json",
  "phishing_rf_model.json",
];

function sha256Buffer(buf: Buffer): { sha256: string; sizeBytes: number } {
  return {
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    sizeBytes: buf.length,
  };
}

function sha256File(filePath: string): { sha256: string; sizeBytes: number } {
  const buf = fs.readFileSync(filePath);
  return sha256Buffer(buf);
}

function countRecordsInJson(parsed: unknown): number {
  if (Array.isArray(parsed)) return parsed.length;
  if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.phishingScans) || Array.isArray(obj.malwareScans) || Array.isArray(obj.emailScans)) {
      return (
        (Array.isArray(obj.phishingScans) ? obj.phishingScans.length : 0) +
        (Array.isArray(obj.malwareScans) ? obj.malwareScans.length : 0) +
        (Array.isArray(obj.emailScans) ? obj.emailScans.length : 0)
      );
    }
    if (Array.isArray(obj.evaluations)) return obj.evaluations.length;
    if (Array.isArray(obj.trees)) return obj.trees.length;
    return Object.keys(obj).length;
  }
  return 0;
}

function sanitizeBackupPayload(filename: string, rawContent: Buffer): {
  content: Buffer;
  recordCount: number;
  redactedFields: string[];
} {
  const redactedFields: string[] = [];
  const rawStr = rawContent.toString("utf8");
  let parsed: any = null;
  try {
    parsed = JSON.parse(rawStr);
  } catch {
    return { content: rawContent, recordCount: 0, redactedFields };
  }

  if (filename === "soc_alerts_store.json" && parsed && typeof parsed === "object") {
    const clone = JSON.parse(JSON.stringify(parsed));
    if (clone.integrations && typeof clone.integrations === "object") {
      if (clone.integrations.discordWebhookUrl) {
        clone.integrations.discordWebhookUrl = "";
        redactedFields.push("integrations.discordWebhookUrl");
      }
      if (clone.integrations.slackWebhookUrl) {
        clone.integrations.slackWebhookUrl = "";
        redactedFields.push("integrations.slackWebhookUrl");
      }
    }
    if (clone.userIntegrations && typeof clone.userIntegrations === "object") {
      for (const userCfg of Object.values(clone.userIntegrations) as any[]) {
        if (!userCfg || typeof userCfg !== "object") continue;
        if (userCfg.discordWebhookUrl) {
          userCfg.discordWebhookUrl = "";
          if (!redactedFields.includes("userIntegrations.discordWebhookUrl")) {
            redactedFields.push("userIntegrations.discordWebhookUrl");
          }
        }
        if (userCfg.slackWebhookUrl) {
          userCfg.slackWebhookUrl = "";
          if (!redactedFields.includes("userIntegrations.slackWebhookUrl")) {
            redactedFields.push("userIntegrations.slackWebhookUrl");
          }
        }
      }
    }
    const cleanBuf = Buffer.from(JSON.stringify(clone, null, 2), "utf8");
    return {
      content: cleanBuf,
      recordCount: countRecordsInJson(clone),
      redactedFields,
    };
  }

  return {
    content: rawContent,
    recordCount: countRecordsInJson(parsed),
    redactedFields,
  };
}

function computeManifestDigest(
  files: Array<{ filename: string; sha256: string; sizeBytes: number }>,
  createdAt: string,
  backupId: string
): string {
  const canonicalFiles = files.map((f) => ({
    filename: f.filename,
    sha256: f.sha256,
    sizeBytes: f.sizeBytes,
  }));
  const payload = JSON.stringify({ backupId, createdAt, files: canonicalFiles });
  return crypto.createHash("sha256").update(payload).digest("hex");
}

function computeManifestHmac(manifestSha256: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(manifestSha256).digest("hex");
}

export function isSafeBackupId(id: string): boolean {
  return SAFE_BACKUP_ID_RE.test(id);
}

export class BackupService {
  private readonly dataDir: string;
  private readonly backupsDir: string;
  private readonly maxBackups: number;
  private onTamperDetected?: (result: BackupVerificationResult) => void;

  constructor(
    dataDir = DEFAULT_DATA_DIR,
    opts?: {
      maxBackups?: number;
      onTamperDetected?: (result: BackupVerificationResult) => void;
    }
  ) {
    this.dataDir = path.resolve(dataDir);
    this.backupsDir = path.resolve(this.dataDir, "backups");
    this.maxBackups = opts?.maxBackups ?? DEFAULT_MAX_BACKUPS;
    this.onTamperDetected = opts?.onTamperDetected;
  }

  public setTamperHandler(fn: (result: BackupVerificationResult) => void): void {
    this.onTamperDetected = fn;
  }

  private resolveSafeBackupDir(backupId: string): string {
    const cleanId = String(backupId || "").trim();
    if (!isSafeBackupId(cleanId)) {
      throw Object.assign(new Error("Invalid backup identifier."), {
        statusCode: 400,
        code: "INVALID_BACKUP_ID",
      });
    }
    const base = path.resolve(this.backupsDir);
    const resolved = path.resolve(base, cleanId);
    if (!resolved.startsWith(base + path.sep)) {
      throw Object.assign(new Error("Backup path escapes permitted directory."), {
        statusCode: 400,
        code: "INVALID_BACKUP_PATH",
      });
    }
    return resolved;
  }

  private pruneOldBackups(protectedBackupId: string): number {
    const all = this.listBackups();
    if (all.length <= this.maxBackups) return 0;

    // Delete oldest first beyond retention cap, preferring MANUAL before PRE_RESTORE
    const sortedOldestFirst = [...all].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    const excess = all.length - this.maxBackups;
    const candidates = [
      ...sortedOldestFirst.filter((m) => m.backupId !== protectedBackupId && m.triggerType !== "PRE_RESTORE"),
      ...sortedOldestFirst.filter((m) => m.backupId !== protectedBackupId && m.triggerType === "PRE_RESTORE"),
    ];

    let pruned = 0;
    for (const candidate of candidates) {
      if (pruned >= excess) break;
      try {
        const dir = this.resolveSafeBackupDir(candidate.backupId);
        fs.rmSync(dir, { recursive: true, force: true });
        pruned += 1;
      } catch {
        // Ignore prune error
      }
    }
    return pruned;
  }

  public createBackup(
    actorEmail: string,
    triggerType: BackupTriggerType = "MANUAL",
    requestId?: string
  ): BackupManifest {
    const now = new Date();
    const stamp = now.toISOString().replace(/[:.]/g, "-");
    const backupId = `bkp_${stamp}_${crypto.randomBytes(2).toString("hex")}`;
    const targetDir = this.resolveSafeBackupDir(backupId);

    fs.mkdirSync(targetDir, { recursive: true });

    const files: BackupFileEntry[] = [];
    const allRedacted = new Set<string>();
    let totalBytes = 0;

    for (const filename of CRITICAL_FILES) {
      const srcPath = path.join(this.dataDir, filename);
      if (!fs.existsSync(srcPath)) continue;
      const rawBuf = fs.readFileSync(srcPath);
      const { content, recordCount, redactedFields } = sanitizeBackupPayload(filename, rawBuf);
      redactedFields.forEach((f) => allRedacted.add(f));

      const destPath = path.join(targetDir, filename);
      fs.writeFileSync(destPath, content, { mode: 0o600 });
      const { sha256, sizeBytes } = sha256Buffer(content);
      totalBytes += sizeBytes;
      files.push({ filename, sha256, sizeBytes, recordCount });
    }

    const createdAt = now.toISOString();
    const manifestSha256 = computeManifestDigest(files, createdAt, backupId);
    const signingSecret = (process.env.BACKUP_SIGNING_SECRET || "").trim();
    const hmacSigned = Boolean(signingSecret);
    const manifestHmac = hmacSigned ? computeManifestHmac(manifestSha256, signingSecret) : undefined;

    const manifest: BackupManifest = {
      backupId,
      createdAt,
      createdBy: actorEmail,
      triggerType,
      storageMode: "LOCAL_DISK",
      secretsExcluded: true,
      redactedFields: Array.from(allRedacted),
      fileCount: files.length,
      totalBytes,
      files,
      manifestSha256,
      hmacSigned,
      manifestHmac,
    };

    const manifestPath = path.join(targetDir, "manifest.json");
    const tmp = `${manifestPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(manifest, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, manifestPath);

    const prunedCount = this.pruneOldBackups(backupId);

    auditLogService.record({
      actor: actorEmail,
      actorRole: "ADMIN",
      service: "SYSTEM",
      action: triggerType === "PRE_RESTORE" ? "BACKUP_PRE_RESTORE_CREATED" : "BACKUP_CREATED",
      severity: "INFO",
      targetId: backupId,
      requestId,
      summary: `Created ${triggerType} snapshot ${backupId} (${files.length} files, ${totalBytes} bytes, secrets excluded${
        prunedCount > 0 ? `, pruned ${prunedCount} oldest` : ""
      })`,
    });

    return manifest;
  }

  public listBackups(): BackupManifest[] {
    if (!fs.existsSync(this.backupsDir)) return [];
    const dirs = fs.readdirSync(this.backupsDir, { withFileTypes: true }).filter((d) => d.isDirectory());
    const manifests: BackupManifest[] = [];
    for (const dir of dirs) {
      if (!isSafeBackupId(dir.name)) continue;
      const mPath = path.join(this.backupsDir, dir.name, "manifest.json");
      if (!fs.existsSync(mPath)) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(mPath, "utf8")) as BackupManifest;
        if (parsed?.backupId) {
          manifests.push({
            ...parsed,
            triggerType: parsed.triggerType || "MANUAL",
            storageMode: parsed.storageMode || "LOCAL_DISK",
            secretsExcluded: parsed.secretsExcluded !== false,
            redactedFields: Array.isArray(parsed.redactedFields) ? parsed.redactedFields : [],
            hmacSigned: Boolean(parsed.hmacSigned),
          });
        }
      } catch {
        // Ignore malformed backup directory
      }
    }
    return manifests.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  public getBackupDetail(backupId: string): {
    manifest: BackupManifest;
    verification: BackupVerificationResult;
  } {
    const targetDir = this.resolveSafeBackupDir(backupId);
    const manifestPath = path.join(targetDir, "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      throw Object.assign(new Error("Backup snapshot manifest not found."), {
        statusCode: 404,
        code: "BACKUP_NOT_FOUND",
      });
    }
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as BackupManifest;
    const verification = this.verifyBackup(backupId, { suppressTamperAlert: true });
    return { manifest, verification };
  }

  public verifyBackup(
    backupId: string,
    opts?: { actorEmail?: string; requestId?: string; suppressTamperAlert?: boolean }
  ): BackupVerificationResult {
    const targetDir = this.resolveSafeBackupDir(backupId);
    const manifestPath = path.join(targetDir, "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      throw Object.assign(new Error("Backup snapshot manifest not found."), {
        statusCode: 404,
        code: "BACKUP_NOT_FOUND",
      });
    }

    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as BackupManifest;
    const expectedManifestSha = computeManifestDigest(manifest.files || [], manifest.createdAt, manifest.backupId);
    const manifestIntegrityOk =
      manifest.backupId === backupId && expectedManifestSha === manifest.manifestSha256;

    const signingSecret = (process.env.BACKUP_SIGNING_SECRET || "").trim();
    let hmacValid: boolean | null = null;
    if (manifest.hmacSigned && signingSecret) {
      const expectedHmac = computeManifestHmac(manifest.manifestSha256, signingSecret);
      hmacValid = manifest.manifestHmac === expectedHmac;
    }

    const verifiedFiles: string[] = [];
    const mismatchedFiles: string[] = [];
    const missingFiles: string[] = [];
    const expectedNames = new Set<string>(["manifest.json"]);

    for (const entry of manifest.files || []) {
      const cleanName = path.basename(entry.filename);
      expectedNames.add(cleanName);
      const fPath = path.join(targetDir, cleanName);
      if (!fs.existsSync(fPath)) {
        missingFiles.push(entry.filename);
        continue;
      }
      const actual = sha256File(fPath);
      if (actual.sha256 === entry.sha256) {
        verifiedFiles.push(entry.filename);
      } else {
        mismatchedFiles.push(entry.filename);
      }
    }

    const unexpectedFiles = fs
      .readdirSync(targetDir, { withFileTypes: true })
      .filter((e) => !expectedNames.has(e.name))
      .map((e) => e.name);

    const valid =
      manifestIntegrityOk &&
      (hmacValid === null || hmacValid === true) &&
      mismatchedFiles.length === 0 &&
      missingFiles.length === 0 &&
      unexpectedFiles.length === 0;

    const result: BackupVerificationResult = {
      backupId: manifest.backupId,
      valid,
      checkedAt: new Date().toISOString(),
      manifestIntegrityOk,
      hmacValid,
      verifiedFiles,
      mismatchedFiles,
      missingFiles,
      unexpectedFiles,
    };

    if (!valid && !opts?.suppressTamperAlert) {
      auditLogService.record({
        actor: opts?.actorEmail || "system",
        actorRole: "ADMIN",
        service: "SYSTEM",
        action: "BACKUP_TAMPER_DETECTED",
        severity: "CRITICAL",
        targetId: backupId,
        requestId: opts?.requestId,
        summary: `Integrity check FAILED for ${backupId}: mismatched=[${mismatchedFiles.join(",")}], missing=[${missingFiles.join(",")}], unexpected=[${unexpectedFiles.join(",")}]`,
      });
      this.onTamperDetected?.(result);
    }

    return result;
  }

  public async downloadBackupZip(
    backupId: string,
    actorEmail: string,
    requestId?: string
  ): Promise<{ filename: string; buffer: Buffer }> {
    const targetDir = this.resolveSafeBackupDir(backupId);
    const manifestPath = path.join(targetDir, "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      throw Object.assign(new Error("Backup snapshot manifest not found."), {
        statusCode: 404,
        code: "BACKUP_NOT_FOUND",
      });
    }

    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as BackupManifest;
    const zip = new JSZip();
    zip.file("manifest.json", fs.readFileSync(manifestPath));
    for (const entry of manifest.files || []) {
      const cleanName = path.basename(entry.filename);
      const fPath = path.join(targetDir, cleanName);
      if (fs.existsSync(fPath)) {
        zip.file(cleanName, fs.readFileSync(fPath));
      }
    }

    const buffer = await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
    auditLogService.record({
      actor: actorEmail,
      actorRole: "ADMIN",
      service: "SYSTEM",
      action: "BACKUP_DOWNLOADED",
      severity: "INFO",
      targetId: backupId,
      requestId,
      summary: `Downloaded backup archive ${backupId}.zip (${buffer.length} bytes)`,
    });

    return {
      filename: `${backupId}.zip`,
      buffer,
    };
  }

  public previewRestore(backupId: string): BackupRestorePreview {
    const targetDir = this.resolveSafeBackupDir(backupId);
    const verification = this.verifyBackup(backupId);
    if (!verification.valid) {
      throw Object.assign(
        new Error(
          `Cannot preview restore: snapshot ${backupId} failed SHA-256 integrity verification.`
        ),
        { statusCode: 409, code: "BACKUP_TAMPERED", verification }
      );
    }

    const manifest = JSON.parse(
      fs.readFileSync(path.join(targetDir, "manifest.json"), "utf8")
    ) as BackupManifest;

    const fileDiffs: BackupRestoreFileDiff[] = (manifest.files || []).map((entry) => {
      const cleanName = path.basename(entry.filename);
      const snapPath = path.join(targetDir, cleanName);
      const livePath = path.join(this.dataDir, cleanName);

      let snapshotCount = entry.recordCount ?? 0;
      try {
        snapshotCount = countRecordsInJson(JSON.parse(fs.readFileSync(snapPath, "utf8")));
      } catch {
        // fallback to manifest recordCount
      }

      let liveCount = 0;
      let liveSha256: string | null = null;
      if (fs.existsSync(livePath)) {
        const liveRaw = fs.readFileSync(livePath);
        const cleanLive = sanitizeBackupPayload(cleanName, liveRaw);
        liveCount = cleanLive.recordCount;
        liveSha256 = sha256Buffer(cleanLive.content).sha256;
      }

      const changed = liveSha256 !== entry.sha256;
      const deltaCount = snapshotCount - liveCount;
      const deltaPrefix = deltaCount > 0 ? `+${deltaCount}` : String(deltaCount);
      return {
        filename: cleanName,
        snapshotCount,
        liveCount,
        deltaCount,
        snapshotSha256: entry.sha256,
        liveSha256,
        changed,
        summary: changed
          ? `${liveCount} live -> ${snapshotCount} in snapshot (${deltaPrefix} records)`
          : `Unchanged (${liveCount} records)`,
      };
    });

    const suffix = backupId.slice(-8);
    return {
      backupId,
      valid: true,
      createdAt: manifest.createdAt,
      triggerType: manifest.triggerType || "MANUAL",
      expectedConfirmToken: `RESTORE ${suffix}`,
      secretsExcluded: manifest.secretsExcluded !== false,
      fileDiffs,
      warnings: [
        "Executing restore creates an automatic PRE_RESTORE snapshot of current live state before overwriting files.",
        "Webhook URL secrets are excluded from snapshots; live webhook integrations remain preserved.",
      ],
    };
  }

  public applyRestore(input: {
    backupId: string;
    confirmToken: string;
    actorEmail: string;
    requestId?: string;
    onRestored?: (restoredFiles: string[]) => void;
  }): {
    restoredBackupId: string;
    preRestoreBackupId: string;
    restoredFiles: string[];
    restoredAt: string;
  } {
    const targetDir = this.resolveSafeBackupDir(input.backupId);
    const expectedToken = `RESTORE ${input.backupId.slice(-8)}`;
    if (String(input.confirmToken || "").trim() !== expectedToken) {
      throw Object.assign(
        new Error(`Confirmation mismatch. Type "${expectedToken}" to authorize restore.`),
        { statusCode: 400, code: "INVALID_CONFIRM_TOKEN" }
      );
    }

    const verification = this.verifyBackup(input.backupId, {
      actorEmail: input.actorEmail,
      requestId: input.requestId,
    });
    if (!verification.valid) {
      throw Object.assign(
        new Error(`Restore aborted: snapshot ${input.backupId} failed integrity verification.`),
        { statusCode: 409, code: "BACKUP_TAMPERED", verification }
      );
    }

    const manifest = JSON.parse(
      fs.readFileSync(path.join(targetDir, "manifest.json"), "utf8")
    ) as BackupManifest;

    // Step 1: Stage & validate all JSON files before mutating live data
    const stagedWrites: Array<{ filename: string; content: Buffer }> = [];
    for (const entry of manifest.files || []) {
      const cleanName = path.basename(entry.filename);
      if (!CRITICAL_FILES.includes(cleanName)) continue;
      const snapPath = path.join(targetDir, cleanName);
      const buf = fs.readFileSync(snapPath);
      try {
        JSON.parse(buf.toString("utf8"));
      } catch {
        throw Object.assign(new Error(`Staged restore failed JSON validation for ${cleanName}.`), {
          statusCode: 422,
          code: "BACKUP_CORRUPT_JSON",
        });
      }
      stagedWrites.push({ filename: cleanName, content: buf });
    }

    // Step 2: Create automatic PRE_RESTORE snapshot of current live state
    const preRestoreManifest = this.createBackup(input.actorEmail, "PRE_RESTORE", input.requestId);
    const preRestoreDir = this.resolveSafeBackupDir(preRestoreManifest.backupId);

    // Step 3: Preserve live webhook URLs before overwriting soc_alerts_store.json
    let liveDiscordUrl = "";
    let liveSlackUrl = "";
    let liveUserIntegrations: Record<string, any> | undefined;
    const liveAlertsPath = path.join(this.dataDir, "soc_alerts_store.json");
    if (fs.existsSync(liveAlertsPath)) {
      try {
        const liveAlerts = JSON.parse(fs.readFileSync(liveAlertsPath, "utf8"));
        liveDiscordUrl = String(liveAlerts?.integrations?.discordWebhookUrl || "");
        liveSlackUrl = String(liveAlerts?.integrations?.slackWebhookUrl || "");
        if (liveAlerts?.userIntegrations && typeof liveAlerts.userIntegrations === "object") {
          liveUserIntegrations = liveAlerts.userIntegrations;
        }
      } catch {
        // Ignore parse error
      }
    }

    // Step 4: Apply atomically with rollback if any write fails
    const restoredFiles: string[] = [];
    try {
      for (const item of stagedWrites) {
        const destPath = path.join(this.dataDir, item.filename);
        let writeBuf = item.content;
        if (item.filename === "soc_alerts_store.json") {
          const parsed = JSON.parse(item.content.toString("utf8"));
          if (parsed && typeof parsed === "object") {
            if (parsed.integrations && typeof parsed.integrations === "object") {
              if (liveDiscordUrl) parsed.integrations.discordWebhookUrl = liveDiscordUrl;
              if (liveSlackUrl) parsed.integrations.slackWebhookUrl = liveSlackUrl;
            }
            if (liveUserIntegrations) {
              parsed.userIntegrations = liveUserIntegrations;
            }
            writeBuf = Buffer.from(JSON.stringify(parsed, null, 2), "utf8");
          }
        }
        const tmp = `${destPath}.restore.tmp`;
        fs.writeFileSync(tmp, writeBuf, { mode: 0o600 });
        fs.renameSync(tmp, destPath);
        restoredFiles.push(item.filename);
      }
    } catch (err: any) {
      // Rollback from PRE_RESTORE
      for (const file of restoredFiles) {
        const rollbackSrc = path.join(preRestoreDir, file);
        const rollbackDest = path.join(this.dataDir, file);
        if (fs.existsSync(rollbackSrc)) {
          fs.copyFileSync(rollbackSrc, rollbackDest);
        }
      }
      throw Object.assign(
        new Error(`Restore failed during write and was rolled back cleanly: ${err?.message || "IO error"}`),
        { statusCode: 500, code: "RESTORE_ROLLED_BACK" }
      );
    }

    input.onRestored?.(restoredFiles);

    const restoredAt = new Date().toISOString();
    auditLogService.record({
      actor: input.actorEmail,
      actorRole: "ADMIN",
      service: "SYSTEM",
      action: "BACKUP_RESTORED",
      severity: "CRITICAL",
      targetId: input.backupId,
      requestId: input.requestId,
      summary: `Restored snapshot ${input.backupId} (${restoredFiles.length} files); pre-restore backup ${preRestoreManifest.backupId} saved`,
      metadata: {
        restoredFiles,
        preRestoreBackupId: preRestoreManifest.backupId,
      },
    });

    return {
      restoredBackupId: input.backupId,
      preRestoreBackupId: preRestoreManifest.backupId,
      restoredFiles,
      restoredAt,
    };
  }

  public deleteBackup(backupId: string, actorEmail: string, requestId?: string): { deletedId: string } {
    const targetDir = this.resolveSafeBackupDir(backupId);
    if (!fs.existsSync(targetDir)) {
      throw Object.assign(new Error("Backup snapshot not found."), {
        statusCode: 404,
        code: "BACKUP_NOT_FOUND",
      });
    }
    fs.rmSync(targetDir, { recursive: true, force: true });
    auditLogService.record({
      actor: actorEmail,
      actorRole: "ADMIN",
      service: "SYSTEM",
      action: "BACKUP_DELETED",
      severity: "HIGH",
      targetId: backupId,
      requestId,
      summary: `Deleted backup snapshot ${backupId}`,
    });
    return { deletedId: backupId };
  }
}

export const backupService = new BackupService();
