import axios from "axios";
import fs from "fs";
import net from "net";
import path from "path";

export type AlertSeverityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type WebhookChannel = "discord" | "slack";
export type WebhookDeliveryOutcome =
  | "SENT"
  | "FAILED"
  | "FILTERED_THRESHOLD"
  | "SKIPPED_DEDUPE"
  | "RATE_LIMITED";

export interface WebhookDeliveryLogEntry {
  id: string;
  channel: WebhookChannel;
  alertId: string;
  alertTitle: string;
  isTest: boolean;
  status: WebhookDeliveryOutcome;
  httpStatus: number | null;
  errorSummary: string | null;
  sentAt: string;
}

export interface StoredIntegrationConfig {
  alertThreshold: AlertSeverityLevel;
  discordWebhookUrl: string;
  slackWebhookUrl: string;
  notificationsEnabled: boolean;
  browserPushStatus: "READY" | "ENABLED" | "NOT_SUBSCRIBED";
  updatedAt?: string;
  updatedBy?: string;
}

export interface PublicIntegrationConfig {
  alertThreshold: AlertSeverityLevel;
  notificationsEnabled: boolean;
  discord: { configured: boolean; maskedUrl: string };
  slack: { configured: boolean; maskedUrl: string };
  browserPush: { status: "READY" | "ENABLED" | "NOT_SUBSCRIBED" };
  recentDeliveries: WebhookDeliveryLogEntry[];
  updatedAt?: string;
  scope?: "global" | "personal" | "locked";
}

export interface WebhookAlertPayload {
  id: string;
  title: string;
  description: string;
  severity: AlertSeverityLevel;
  eventType: string;
  source: string;
  createdAt: string;
  occurrenceCount?: number;
  metadata?: {
    cveId?: string;
    indicator?: string;
    indicatorCount?: number;
    routeTarget?: string;
    riskScore?: number;
    engineRatio?: string;
  };
}

export interface UrlValidationResult {
  valid: boolean;
  channel?: WebhookChannel;
  normalizedUrl?: string;
  error?: string;
}

const DISCORD_ALLOWED_HOSTS = new Set([
  "discord.com",
  "discordapp.com",
  "canary.discord.com",
  "ptb.discord.com",
]);

const SLACK_ALLOWED_HOSTS = new Set(["hooks.slack.com"]);

const DISCORD_PATH_RE = /^\/api\/webhooks\/\d{6,25}\/[A-Za-z0-9._-]{8,128}$/;
const SLACK_PATH_RE = /^\/services\/T[A-Za-z0-9]{2,24}\/B[A-Za-z0-9]{2,24}\/[A-Za-z0-9._-]{12,64}$/;

const SEVERITY_RANK: Record<string, number> = {
  INFO: 1,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

const MAX_DELIVERY_LOG = 50;
const TEST_COOLDOWN_MS = 10_000;

export function normalizeThreshold(raw: unknown): AlertSeverityLevel {
  const upper = String(raw || "MEDIUM").toUpperCase().trim();
  if (upper === "CRITICAL") return "CRITICAL";
  if (upper === "HIGH") return "HIGH";
  if (upper === "LOW" || upper === "INFO") return "LOW";
  return "MEDIUM";
}

export function getSeverityRank(severity: unknown): number {
  const upper = String(severity || "LOW").toUpperCase().trim();
  return SEVERITY_RANK[upper] ?? 1;
}

function isPrivateOrMetadataHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal" ||
    host === "metadata"
  ) {
    return true;
  }
  const ipVer = net.isIP(host);
  if (ipVer !== 0) {
    return true; // Block all raw IPv4/IPv6 literals (127.0.0.1, 169.254.169.254, 10.x, etc.)
  }
  return false;
}

export function validateWebhookUrl(
  rawUrl: string,
  expectedChannel?: WebhookChannel
): UrlValidationResult {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    return { valid: false, error: "Webhook URL is required." };
  }
  if (trimmed.length > 512) {
    return { valid: false, error: "Webhook URL exceeds maximum allowed length." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: "Malformed webhook URL." };
  }

  if (parsed.protocol !== "https:") {
    return { valid: false, error: "Only HTTPS webhook URLs are permitted." };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: "Credentials inside webhook URLs are prohibited." };
  }
  if (parsed.search || parsed.hash) {
    return { valid: false, error: "Query parameters and fragments are not permitted in webhook URLs." };
  }
  if (parsed.port && parsed.port !== "443") {
    return { valid: false, error: "Non-standard ports are not permitted for webhooks." };
  }

  const host = parsed.hostname.toLowerCase();
  if (isPrivateOrMetadataHost(host)) {
    return { valid: false, error: "Private, loopback, IP-literal, and metadata hosts are blocked." };
  }

  const isDiscordHost = DISCORD_ALLOWED_HOSTS.has(host);
  const isSlackHost = SLACK_ALLOWED_HOSTS.has(host);

  if (expectedChannel === "discord") {
    if (!isDiscordHost) {
      return { valid: false, error: "Discord webhook must use discord.com or discordapp.com over HTTPS." };
    }
    if (!DISCORD_PATH_RE.test(parsed.pathname)) {
      return {
        valid: false,
        error: "Invalid Discord webhook path (expected /api/webhooks/<numeric-id>/<token>).",
      };
    }
    return { valid: true, channel: "discord", normalizedUrl: `${parsed.origin}${parsed.pathname}` };
  }

  if (expectedChannel === "slack") {
    if (!isSlackHost) {
      return { valid: false, error: "Slack webhook must use https://hooks.slack.com." };
    }
    if (!SLACK_PATH_RE.test(parsed.pathname)) {
      return {
        valid: false,
        error: "Invalid Slack webhook path (expected /services/T.../B.../key).",
      };
    }
    return { valid: true, channel: "slack", normalizedUrl: `${parsed.origin}${parsed.pathname}` };
  }

  if (isDiscordHost && DISCORD_PATH_RE.test(parsed.pathname)) {
    return { valid: true, channel: "discord", normalizedUrl: `${parsed.origin}${parsed.pathname}` };
  }
  if (isSlackHost && SLACK_PATH_RE.test(parsed.pathname)) {
    return { valid: true, channel: "slack", normalizedUrl: `${parsed.origin}${parsed.pathname}` };
  }

  return {
    valid: false,
    error: "Webhook URL must be a verified Discord or Slack incoming webhook endpoint.",
  };
}

export function maskWebhookUrl(rawUrl: string): string {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (DISCORD_ALLOWED_HOSTS.has(host)) {
      const parts = parsed.pathname.split("/").filter(Boolean); // ["api", "webhooks", id, token]
      if (parts.length >= 4) {
        const idPrefix = parts[2].slice(0, 6);
        const tokenTail = parts[3].slice(-4);
        return `${parsed.origin}/api/webhooks/${idPrefix}…${tokenTail}`;
      }
    }
    if (SLACK_ALLOWED_HOSTS.has(host)) {
      const parts = parsed.pathname.split("/").filter(Boolean); // ["services", T, B, key]
      if (parts.length >= 4) {
        const workspacePrefix = parts[1].slice(0, 3);
        const keyTail = parts[3].slice(-3);
        return `${parsed.origin}/services/${workspacePrefix}…${keyTail}`;
      }
    }
  } catch {
    // Fallback below
  }
  return "https://***…***";
}

export function isMaskedWebhookValue(rawValue: unknown): boolean {
  if (typeof rawValue !== "string") return false;
  const trimmed = rawValue.trim();
  return trimmed.includes("…") || trimmed.includes("...");
}

export function sanitizeWebhookText(raw: unknown, maxLen: number): string {
  return String(raw ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/\r\n?/g, "\n")
    .trim()
    .slice(0, maxLen);
}

export function escapeSlackMrkdwn(raw: unknown, maxLen = 2800): string {
  const clean = sanitizeWebhookText(raw, maxLen);
  return clean
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/@(everyone|here|channel)/gi, "@\u200B$1");
}

function getDiscordColor(severity: AlertSeverityLevel): number {
  if (severity === "CRITICAL") return 0xef4444;
  if (severity === "HIGH") return 0xf97316;
  if (severity === "MEDIUM") return 0xf59e0b;
  return 0x3b82f6;
}

export function buildDiscordEmbedPayload(
  alert: WebhookAlertPayload,
  opts: { isTest?: boolean; dashboardUrl?: string } = {}
) {
  const prefix = opts.isTest ? "[TEST] " : "";
  const title = sanitizeWebhookText(`${prefix}[${alert.severity}] ${alert.title}`, 256);
  const description = sanitizeWebhookText(alert.description, 4096) || "CyberShield SOC security alert.";
  const indicatorVal = alert.metadata?.cveId || alert.metadata?.indicator || alert.eventType || "N/A";
  const fields: Array<{ name: string; value: string; inline: boolean }> = [
    { name: "Severity", value: sanitizeWebhookText(alert.severity, 32), inline: true },
    { name: "Source", value: sanitizeWebhookText(alert.source || "CyberShield SOC", 128), inline: true },
    { name: "Indicator / CVE", value: sanitizeWebhookText(indicatorVal, 1024), inline: true },
  ];

  if (alert.occurrenceCount && alert.occurrenceCount > 1) {
    fields.push({ name: "Occurrences", value: String(alert.occurrenceCount), inline: true });
  }
  if (opts.dashboardUrl) {
    fields.push({
      name: "Dashboard Reference",
      value: sanitizeWebhookText(opts.dashboardUrl, 1024),
      inline: false,
    });
  }

  return {
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title,
        description,
        color: opts.isTest ? 0x10b981 : getDiscordColor(alert.severity),
        fields: fields.slice(0, 25),
        footer: {
          text: sanitizeWebhookText(
            `CyberShield AI SOC • ID: ${alert.id}${opts.isTest ? " • Test Dispatch" : ""}`,
            256
          ),
        },
        timestamp: alert.createdAt || new Date().toISOString(),
      },
    ],
  };
}

export function buildSlackBlockKitPayload(
  alert: WebhookAlertPayload,
  opts: { isTest?: boolean; dashboardUrl?: string } = {}
) {
  const badge =
    alert.severity === "CRITICAL"
      ? "[CRITICAL]"
      : alert.severity === "HIGH"
      ? "[HIGH]"
      : alert.severity === "MEDIUM"
      ? "[MEDIUM]"
      : "[LOW]";
  const testPrefix = opts.isTest ? "[TEST] " : "";
  const headerText = sanitizeWebhookText(
    `${testPrefix}${badge} ${alert.title}`.replace(/[<>]/g, ""),
    150
  );
  const safeDesc = escapeSlackMrkdwn(alert.description || "CyberShield SOC security event.", 2600);
  const indicatorVal = escapeSlackMrkdwn(
    alert.metadata?.cveId || alert.metadata?.indicator || alert.eventType || "N/A",
    200
  );
  const sourceVal = escapeSlackMrkdwn(alert.source || "CyberShield SOC", 120);

  const fields = [
    { type: "mrkdwn", text: `*Severity:*\n${escapeSlackMrkdwn(alert.severity, 32)}` },
    { type: "mrkdwn", text: `*Source:*\n${sourceVal}` },
    { type: "mrkdwn", text: `*Indicator / CVE:*\n\`${indicatorVal}\`` },
    {
      type: "mrkdwn",
      text: `*Alert ID:*\n\`${escapeSlackMrkdwn(alert.id, 64)}\``,
    },
  ];

  const blocks: any[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: headerText,
        emoji: false,
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: safeDesc,
      },
    },
    {
      type: "section",
      fields,
    },
    {
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: `CyberShield AI SOC | ${escapeSlackMrkdwn(alert.createdAt, 64)}${
            opts.dashboardUrl ? ` | ${escapeSlackMrkdwn(opts.dashboardUrl, 200)}` : ""
          }`,
        },
      ],
    },
  ];

  return {
    text: `${testPrefix}*${badge}* ${escapeSlackMrkdwn(alert.title, 200)} — ${escapeSlackMrkdwn(alert.description, 400)}`,
    blocks,
  };
}

export type HttpPostFn = (
  url: string,
  body: unknown,
  config: { timeout: number; maxRedirects: number; headers: Record<string, string> }
) => Promise<{ status: number; headers?: Record<string, any> }>;

export interface WebhookPersistenceAdapter {
  loadConfig: () => Promise<Partial<StoredIntegrationConfig> | null>;
  saveConfig: (cfg: StoredIntegrationConfig) => Promise<void>;
  loadUserConfigs?: () => Promise<Record<string, Partial<StoredIntegrationConfig>> | null>;
  saveUserConfigs?: (cfgs: Record<string, StoredIntegrationConfig>) => Promise<void>;
}

const DEFAULT_CONFIG: StoredIntegrationConfig = {
  alertThreshold: "MEDIUM",
  discordWebhookUrl: "",
  slackWebhookUrl: "",
  notificationsEnabled: true,
  browserPushStatus: "READY",
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class WebhookService {
  private config: StoredIntegrationConfig = { ...DEFAULT_CONFIG };
  private userConfigs = new Map<string, StoredIntegrationConfig>();
  private deliveryLog: WebhookDeliveryLogEntry[] = [];
  private userDeliveryLogs = new Map<string, WebhookDeliveryLogEntry[]>();
  private testCooldownUntil = new Map<string, number>();
  private readonly httpPost: HttpPostFn;
  private readonly persistence?: WebhookPersistenceAdapter;
  private readonly dashboardUrl?: string;

  constructor(opts: {
    httpPost?: HttpPostFn;
    persistence?: WebhookPersistenceAdapter;
    dashboardUrl?: string;
    initialConfig?: Partial<StoredIntegrationConfig>;
  } = {}) {
    this.httpPost =
      opts.httpPost ??
      (async (url, body, cfg) => {
        const resp = await axios.post(url, body, {
          timeout: cfg.timeout,
          maxRedirects: cfg.maxRedirects,
          headers: cfg.headers,
          validateStatus: () => true,
        });
        return { status: resp.status, headers: resp.headers as Record<string, any> };
      });
    this.persistence = opts.persistence;
    this.dashboardUrl = opts.dashboardUrl;
    if (opts.initialConfig) {
      this.config = {
        ...DEFAULT_CONFIG,
        ...opts.initialConfig,
        alertThreshold: normalizeThreshold(opts.initialConfig.alertThreshold),
      };
    }
  }

  private sanitizeLoadedConfig(loaded: Partial<StoredIntegrationConfig>): StoredIntegrationConfig {
    return {
      ...DEFAULT_CONFIG,
      ...loaded,
      alertThreshold: normalizeThreshold(loaded.alertThreshold),
      discordWebhookUrl: validateWebhookUrl(loaded.discordWebhookUrl || "", "discord").valid
        ? String(loaded.discordWebhookUrl).trim()
        : "",
      slackWebhookUrl: validateWebhookUrl(loaded.slackWebhookUrl || "", "slack").valid
        ? String(loaded.slackWebhookUrl).trim()
        : "",
    };
  }

  public async hydrate(): Promise<void> {
    if (!this.persistence) return;
    try {
      const loaded = await this.persistence.loadConfig();
      if (loaded) {
        this.config = this.sanitizeLoadedConfig(loaded);
      }
      if (this.persistence.loadUserConfigs) {
        const loadedUsers = await this.persistence.loadUserConfigs();
        if (loadedUsers && typeof loadedUsers === "object") {
          for (const [rawEmail, cfg] of Object.entries(loadedUsers)) {
            const key = String(rawEmail || "").toLowerCase().trim();
            if (!key || !cfg || typeof cfg !== "object") continue;
            this.userConfigs.set(key, this.sanitizeLoadedConfig(cfg));
          }
        }
      }
    } catch {
      // Fall back to in-memory defaults
    }
  }

  public getRawConfigForServer(): StoredIntegrationConfig {
    return { ...this.config };
  }

  public getRawUserConfigForServer(email: string): StoredIntegrationConfig {
    const key = String(email || "").toLowerCase().trim();
    return { ...(this.userConfigs.get(key) ?? DEFAULT_CONFIG) };
  }

  private buildMaskedPublicConfig(
    cfg: StoredIntegrationConfig,
    deliveries: WebhookDeliveryLogEntry[],
    scope: "global" | "personal"
  ): PublicIntegrationConfig {
    const discordConfigured = Boolean(cfg.discordWebhookUrl);
    const slackConfigured = Boolean(cfg.slackWebhookUrl);
    return {
      alertThreshold: cfg.alertThreshold,
      notificationsEnabled: cfg.notificationsEnabled,
      discord: {
        configured: discordConfigured,
        maskedUrl: discordConfigured ? maskWebhookUrl(cfg.discordWebhookUrl) : "",
      },
      slack: {
        configured: slackConfigured,
        maskedUrl: slackConfigured ? maskWebhookUrl(cfg.slackWebhookUrl) : "",
      },
      browserPush: { status: cfg.browserPushStatus },
      recentDeliveries: deliveries.slice(0, MAX_DELIVERY_LOG),
      updatedAt: cfg.updatedAt,
      scope,
    };
  }

  public getPublicConfig(role: "guest" | "analyst" | "admin"): PublicIntegrationConfig {
    const discordConfigured = Boolean(this.config.discordWebhookUrl);
    const slackConfigured = Boolean(this.config.slackWebhookUrl);
    if (role === "guest") {
      return {
        alertThreshold: this.config.alertThreshold,
        notificationsEnabled: this.config.notificationsEnabled,
        discord: { configured: discordConfigured, maskedUrl: "" },
        slack: { configured: slackConfigured, maskedUrl: "" },
        browserPush: { status: this.config.browserPushStatus },
        recentDeliveries: [],
        updatedAt: this.config.updatedAt,
        scope: "locked",
      };
    }

    return this.buildMaskedPublicConfig(this.config, this.deliveryLog, "global");
  }

  public getPublicConfigForActor(actor: {
    role: "guest" | "analyst" | "admin";
    email?: string | null;
  }): PublicIntegrationConfig {
    if (actor.role === "guest" || !actor.email) {
      return {
        alertThreshold: DEFAULT_CONFIG.alertThreshold,
        notificationsEnabled: false,
        discord: { configured: false, maskedUrl: "" },
        slack: { configured: false, maskedUrl: "" },
        browserPush: { status: this.config.browserPushStatus },
        recentDeliveries: [],
        scope: "locked",
      };
    }
    if (actor.role === "admin") {
      return this.buildMaskedPublicConfig(this.config, this.deliveryLog, "global");
    }
    const key = actor.email.toLowerCase().trim();
    const userCfg = this.userConfigs.get(key) ?? { ...DEFAULT_CONFIG };
    const deliveries = this.userDeliveryLogs.get(key) ?? [];
    return this.buildMaskedPublicConfig(userCfg, deliveries, "personal");
  }

  private applyConfigPatch(
    current: StoredIntegrationConfig,
    patch: {
      alertThreshold?: string;
      minSeverity?: string;
      discordWebhookUrl?: string;
      slackWebhookUrl?: string;
      clearDiscord?: boolean;
      clearSlack?: boolean;
      notificationsEnabled?: boolean;
      browserPushStatus?: "READY" | "ENABLED" | "NOT_SUBSCRIBED";
    },
    actorEmail: string
  ): { next: StoredIntegrationConfig; changes: string[] } {
    const next: StoredIntegrationConfig = { ...current };
    const changes: string[] = [];

    const rawThreshold = patch.alertThreshold ?? patch.minSeverity;
    if (rawThreshold !== undefined) {
      const normalized = normalizeThreshold(rawThreshold);
      if (normalized !== next.alertThreshold) {
        changes.push(`THRESHOLD_CHANGED:${next.alertThreshold}->${normalized}`);
      }
      next.alertThreshold = normalized;
    }

    if (typeof patch.notificationsEnabled === "boolean") {
      next.notificationsEnabled = patch.notificationsEnabled;
    }

    if (patch.clearDiscord) {
      if (next.discordWebhookUrl) changes.push("DISCORD_WEBHOOK_REMOVED");
      next.discordWebhookUrl = "";
    } else if (patch.discordWebhookUrl !== undefined) {
      const raw = String(patch.discordWebhookUrl).trim();
      if (raw !== "" && !isMaskedWebhookValue(raw)) {
        const check = validateWebhookUrl(raw, "discord");
        if (!check.valid || !check.normalizedUrl) {
          throw Object.assign(new Error(check.error || "Invalid Discord webhook URL."), { statusCode: 400 });
        }
        next.discordWebhookUrl = check.normalizedUrl;
        changes.push("DISCORD_WEBHOOK_UPDATED");
      }
    }

    if (patch.clearSlack) {
      if (next.slackWebhookUrl) changes.push("SLACK_WEBHOOK_REMOVED");
      next.slackWebhookUrl = "";
    } else if (patch.slackWebhookUrl !== undefined) {
      const raw = String(patch.slackWebhookUrl).trim();
      if (raw !== "" && !isMaskedWebhookValue(raw)) {
        const check = validateWebhookUrl(raw, "slack");
        if (!check.valid || !check.normalizedUrl) {
          throw Object.assign(new Error(check.error || "Invalid Slack webhook URL."), { statusCode: 400 });
        }
        next.slackWebhookUrl = check.normalizedUrl;
        changes.push("SLACK_WEBHOOK_UPDATED");
      }
    }

    next.updatedAt = new Date().toISOString();
    next.updatedBy = actorEmail;
    return { next, changes };
  }

  public async updateConfig(
    patch: {
      alertThreshold?: string;
      minSeverity?: string;
      discordWebhookUrl?: string;
      slackWebhookUrl?: string;
      clearDiscord?: boolean;
      clearSlack?: boolean;
      notificationsEnabled?: boolean;
      browserPushStatus?: "READY" | "ENABLED" | "NOT_SUBSCRIBED";
    },
    actorEmail: string
  ): Promise<{ config: PublicIntegrationConfig; changes: string[] }> {
    const { next, changes } = this.applyConfigPatch(this.config, patch, actorEmail);
    this.config = next;

    if (this.persistence) {
      await this.persistence.saveConfig(next).catch(() => {});
    }

    return { config: this.buildMaskedPublicConfig(this.config, this.deliveryLog, "global"), changes };
  }

  public async updateUserConfig(
    patch: {
      alertThreshold?: string;
      minSeverity?: string;
      discordWebhookUrl?: string;
      slackWebhookUrl?: string;
      clearDiscord?: boolean;
      clearSlack?: boolean;
      notificationsEnabled?: boolean;
      browserPushStatus?: "READY" | "ENABLED" | "NOT_SUBSCRIBED";
    },
    actorEmail: string
  ): Promise<{ config: PublicIntegrationConfig; changes: string[] }> {
    const key = actorEmail.toLowerCase().trim();
    const current = this.userConfigs.get(key) ?? { ...DEFAULT_CONFIG };
    const { next, changes } = this.applyConfigPatch(current, patch, actorEmail);
    this.userConfigs.set(key, next);

    if (this.persistence?.saveUserConfigs) {
      const plainRecord: Record<string, StoredIntegrationConfig> = {};
      for (const [k, v] of this.userConfigs.entries()) {
        plainRecord[k] = v;
      }
      await this.persistence.saveUserConfigs(plainRecord).catch(() => {});
    }

    const deliveries = this.userDeliveryLogs.get(key) ?? [];
    return { config: this.buildMaskedPublicConfig(next, deliveries, "personal"), changes };
  }

  private pushDeliveryLog(entry: Omit<WebhookDeliveryLogEntry, "id">): WebhookDeliveryLogEntry {
    const full: WebhookDeliveryLogEntry = {
      ...entry,
      id: `wh_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    };
    this.deliveryLog.unshift(full);
    if (this.deliveryLog.length > MAX_DELIVERY_LOG) {
      this.deliveryLog.length = MAX_DELIVERY_LOG;
    }
    return full;
  }

  private pushUserDeliveryLog(ownerEmail: string, entry: Omit<WebhookDeliveryLogEntry, "id">): WebhookDeliveryLogEntry {
    const key = ownerEmail.toLowerCase().trim();
    const full: WebhookDeliveryLogEntry = {
      ...entry,
      id: `wh_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    };
    const list = this.userDeliveryLogs.get(key) ?? [];
    list.unshift(full);
    if (list.length > MAX_DELIVERY_LOG) {
      list.length = MAX_DELIVERY_LOG;
    }
    this.userDeliveryLogs.set(key, list);
    return full;
  }

  private async postWithBoundedRetry(
    channel: WebhookChannel,
    targetUrl: string,
    body: unknown
  ): Promise<{ ok: boolean; status: WebhookDeliveryOutcome; httpStatus: number | null; errorSummary: string | null }> {
    const check = validateWebhookUrl(targetUrl, channel);
    if (!check.valid || !check.normalizedUrl) {
      return {
        ok: false,
        status: "FAILED",
        httpStatus: null,
        errorSummary: check.error || "Blocked invalid webhook target.",
      };
    }

    const maxAttempts = 2; // Initial try + 1 bounded retry for transient 5xx or short 429
    let lastHttpStatus: number | null = null;
    let lastError = "Webhook delivery failed.";

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const res = await this.httpPost(check.normalizedUrl, body, {
          timeout: 4000,
          maxRedirects: 0,
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "CyberShield-SOC-Webhook/2.0",
          },
        });
        lastHttpStatus = res.status;

        if (res.status >= 200 && res.status < 300) {
          return { ok: true, status: "SENT", httpStatus: res.status, errorSummary: null };
        }

        if (res.status === 429) {
          const retryRaw = res.headers?.["retry-after"] ?? res.headers?.["Retry-After"];
          const retrySec = Number(retryRaw);
          if (attempt === 0 && Number.isFinite(retrySec) && retrySec > 0 && retrySec <= 3) {
            await sleep(Math.round(retrySec * 1000));
            continue;
          }
          return {
            ok: false,
            status: "RATE_LIMITED",
            httpStatus: 429,
            errorSummary: `Upstream rate limited (HTTP 429)`,
          };
        }

        if (res.status >= 500 && attempt === 0) {
          await sleep(450);
          continue;
        }

        lastError =
          res.status === 404
            ? `HTTP 404 — webhook endpoint not found or deleted on ${channel}`
            : `HTTP ${res.status} returned by ${channel}`;
        return { ok: false, status: "FAILED", httpStatus: res.status, errorSummary: lastError };
      } catch (err: any) {
        const msg = sanitizeWebhookText(err?.message || "Network error", 160);
        lastError = msg || "Network timeout or connection error";
        if (attempt === 0) {
          await sleep(350);
          continue;
        }
      }
    }

    return { ok: false, status: "FAILED", httpStatus: lastHttpStatus, errorSummary: lastError };
  }

  public async dispatchAlert(
    alert: WebhookAlertPayload,
    opts: { isDeduplicated?: boolean } = {}
  ): Promise<"sent" | "failed" | "disabled" | "filtered_threshold" | "skipped_dedupe" | "rate_limited"> {
    const targets: Array<{
      cfg: StoredIntegrationConfig;
      log: (entry: Omit<WebhookDeliveryLogEntry, "id">) => WebhookDeliveryLogEntry;
    }> = [];

    if (this.config.notificationsEnabled && (this.config.discordWebhookUrl || this.config.slackWebhookUrl)) {
      targets.push({
        cfg: this.config,
        log: (entry) => this.pushDeliveryLog(entry),
      });
    }

    for (const [ownerEmail, userCfg] of this.userConfigs.entries()) {
      if (userCfg.notificationsEnabled && (userCfg.discordWebhookUrl || userCfg.slackWebhookUrl)) {
        targets.push({
          cfg: userCfg,
          log: (entry) => this.pushUserDeliveryLog(ownerEmail, entry),
        });
      }
    }

    if (targets.length === 0) return "disabled";

    const alertRank = getSeverityRank(alert.severity);
    const inFlightUrlPromises = new Map<
      string,
      Promise<{ ok: boolean; status: WebhookDeliveryOutcome; httpStatus: number | null; errorSummary: string | null }>
    >();
    const tasks: Array<Promise<{ ok: boolean; status: WebhookDeliveryOutcome }>> = [];
    let anyFiltered = false;
    let anyDeduped = false;

    const getOrPost = (channel: WebhookChannel, targetUrl: string, body: unknown) => {
      const cacheKey = `${channel}:${targetUrl}`;
      let p = inFlightUrlPromises.get(cacheKey);
      if (!p) {
        p = this.postWithBoundedRetry(channel, targetUrl, body);
        inFlightUrlPromises.set(cacheKey, p);
      }
      return p;
    };

    const discordPayload = buildDiscordEmbedPayload(alert, { dashboardUrl: this.dashboardUrl });
    const slackPayload = buildSlackBlockKitPayload(alert, { dashboardUrl: this.dashboardUrl });

    for (const target of targets) {
      const { cfg, log } = target;
      const discordUrl = cfg.discordWebhookUrl;
      const slackUrl = cfg.slackWebhookUrl;

      if (opts.isDeduplicated) {
        anyDeduped = true;
        if (discordUrl) {
          log({
            channel: "discord",
            alertId: alert.id,
            alertTitle: sanitizeWebhookText(alert.title, 120),
            isTest: false,
            status: "SKIPPED_DEDUPE",
            httpStatus: null,
            errorSummary: "Suppressed duplicate burst alert",
            sentAt: new Date().toISOString(),
          });
        }
        if (slackUrl) {
          log({
            channel: "slack",
            alertId: alert.id,
            alertTitle: sanitizeWebhookText(alert.title, 120),
            isTest: false,
            status: "SKIPPED_DEDUPE",
            httpStatus: null,
            errorSummary: "Suppressed duplicate burst alert",
            sentAt: new Date().toISOString(),
          });
        }
        continue;
      }

      const minRank = getSeverityRank(cfg.alertThreshold);
      if (alertRank < minRank) {
        anyFiltered = true;
        const configuredChannels: WebhookChannel[] = [
          ...(discordUrl ? (["discord"] as const) : []),
          ...(slackUrl ? (["slack"] as const) : []),
        ];
        for (const ch of configuredChannels) {
          log({
            channel: ch,
            alertId: alert.id,
            alertTitle: sanitizeWebhookText(alert.title, 120),
            isTest: false,
            status: "FILTERED_THRESHOLD",
            httpStatus: null,
            errorSummary: `Below threshold (${alert.severity} < ${cfg.alertThreshold})`,
            sentAt: new Date().toISOString(),
          });
        }
        continue;
      }

      if (discordUrl) {
        tasks.push(
          getOrPost("discord", discordUrl, discordPayload).then((res) => {
            log({
              channel: "discord",
              alertId: alert.id,
              alertTitle: sanitizeWebhookText(alert.title, 120),
              isTest: false,
              status: res.status,
              httpStatus: res.httpStatus,
              errorSummary: res.errorSummary,
              sentAt: new Date().toISOString(),
            });
            return res;
          })
        );
      }

      if (slackUrl) {
        tasks.push(
          getOrPost("slack", slackUrl, slackPayload).then((res) => {
            log({
              channel: "slack",
              alertId: alert.id,
              alertTitle: sanitizeWebhookText(alert.title, 120),
              isTest: false,
              status: res.status,
              httpStatus: res.httpStatus,
              errorSummary: res.errorSummary,
              sentAt: new Date().toISOString(),
            });
            return res;
          })
        );
      }
    }

    if (tasks.length === 0) {
      if (anyDeduped) return "skipped_dedupe";
      if (anyFiltered) return "filtered_threshold";
      return "disabled";
    }

    const results = await Promise.all(tasks);
    if (results.some((r) => r.ok)) return "sent";
    if (results.some((r) => r.status === "RATE_LIMITED")) return "rate_limited";
    return "failed";
  }

  public async sendTestWebhook(params: {
    channel: WebhookChannel;
    webhookUrl?: string;
    actorEmail: string;
    scope?: "global" | "user";
  }): Promise<{
    ok: boolean;
    channel: WebhookChannel;
    httpStatus: number | null;
    message: string;
    delivery: WebhookDeliveryLogEntry;
  }> {
    const channel = params.channel;
    const scope = params.scope === "user" ? "user" : "global";
    const ownerKey = params.actorEmail.toLowerCase().trim();
    const cooldownKey = `${scope}:${ownerKey}:${channel}`;
    const now = Date.now();
    const cooldownUntil = this.testCooldownUntil.get(cooldownKey) || 0;
    if (now < cooldownUntil) {
      const waitSec = Math.max(1, Math.ceil((cooldownUntil - now) / 1000));
      throw Object.assign(new Error(`Test cooldown active for ${channel}. Retry in ${waitSec}s.`), {
        statusCode: 429,
        retryAfterSec: waitSec,
      });
    }

    const activeCfg = scope === "user" ? (this.userConfigs.get(ownerKey) ?? DEFAULT_CONFIG) : this.config;
    const candidate = typeof params.webhookUrl === "string" ? params.webhookUrl.trim() : "";
    let targetUrl = "";
    if (candidate && !isMaskedWebhookValue(candidate)) {
      const check = validateWebhookUrl(candidate, channel);
      if (!check.valid || !check.normalizedUrl) {
        throw Object.assign(new Error(check.error || `Invalid ${channel} webhook URL.`), {
          statusCode: 400,
        });
      }
      targetUrl = check.normalizedUrl;
    } else {
      targetUrl = channel === "discord" ? activeCfg.discordWebhookUrl : activeCfg.slackWebhookUrl;
      if (!targetUrl) {
        throw Object.assign(
          new Error(`No ${channel} webhook URL is configured yet. Enter a valid HTTPS URL first.`),
          { statusCode: 400 }
        );
      }
    }

    this.testCooldownUntil.set(cooldownKey, now + TEST_COOLDOWN_MS);

    const testAlert: WebhookAlertPayload = {
      id: `test_${Date.now()}`,
      title: "CyberShield AI Webhook Connectivity Verification",
      description: `Test alert triggered by ${params.actorEmail}. Active threshold: ${activeCfg.alertThreshold} & Above.`,
      severity: "LOW",
      eventType: "SYSTEM_TEST",
      source: "SOC Integration Settings",
      createdAt: new Date().toISOString(),
      metadata: {
        indicator: "WEBHOOK_VERIFICATION",
      },
    };

    const body =
      channel === "discord"
        ? buildDiscordEmbedPayload(testAlert, { isTest: true, dashboardUrl: this.dashboardUrl })
        : buildSlackBlockKitPayload(testAlert, { isTest: true, dashboardUrl: this.dashboardUrl });

    const res = await this.postWithBoundedRetry(channel, targetUrl, body);
    const logEntry = {
      channel,
      alertId: testAlert.id,
      alertTitle: testAlert.title,
      isTest: true,
      status: res.status,
      httpStatus: res.httpStatus,
      errorSummary: res.errorSummary,
      sentAt: new Date().toISOString(),
    };
    const delivery =
      scope === "user" ? this.pushUserDeliveryLog(ownerKey, logEntry) : this.pushDeliveryLog(logEntry);

    if (!res.ok) {
      throw Object.assign(
        new Error(res.errorSummary || `Test webhook failed for ${channel}.`),
        { statusCode: res.httpStatus === 429 ? 429 : 502, delivery }
      );
    }

    return {
      ok: true,
      channel,
      httpStatus: res.httpStatus,
      message: `Test delivered (HTTP ${res.httpStatus ?? 200})`,
      delivery,
    };
  }
}

export function createFileWebhookPersistence(filePath: string): WebhookPersistenceAdapter {
  const readStore = (): Record<string, any> => {
    try {
      if (!fs.existsSync(filePath)) return {};
      const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  };

  const writeStore = (updater: (existing: Record<string, any>) => void) => {
    try {
      const dir = path.dirname(filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const existing = readStore();
      updater(existing);
      fs.writeFileSync(filePath, JSON.stringify(existing, null, 2), { encoding: "utf8", mode: 0o600 });
    } catch {
      // Ignore persistence write error
    }
  };

  return {
    async loadConfig() {
      const store = readStore();
      return store.integrations ? (store.integrations as Partial<StoredIntegrationConfig>) : null;
    },
    async saveConfig(cfg) {
      writeStore((existing) => {
        existing.integrations = cfg;
      });
    },
    async loadUserConfigs() {
      const store = readStore();
      return store.userIntegrations && typeof store.userIntegrations === "object"
        ? (store.userIntegrations as Record<string, Partial<StoredIntegrationConfig>>)
        : null;
    },
    async saveUserConfigs(cfgs) {
      writeStore((existing) => {
        existing.userIntegrations = cfgs;
      });
    },
  };
}
