import { GoogleGenAI } from "@google/genai";

export interface AiServiceStatus {
  service: "aiAnalysis";
  configured: boolean;
  model: string;
  mode: "GEMINI_LIVE" | "DETERMINISTIC_FALLBACK";
  lastCallAt: string | null;
  lastError: string | null;
  totalCalls: number;
  liveSuccesses: number;
  fallbackCount: number;
}

export interface EmailExplainInput {
  filename: string;
  verdict: "SAFE" | "SUSPICIOUS" | "PHISHING";
  riskScore: number;
  headers: {
    fromRaw?: string;
    fromAddress?: string;
    fromDomain?: string;
    replyToAddress?: string;
    subject?: string;
  };
  authChecks: {
    spf: { status: string; details?: string };
    dkim: { status: string; details?: string };
    dmarc: { status: string; details?: string };
  };
  spoofingFlags: Array<{ type: string; severity: string; title: string; evidence: string }>;
  urgencySignals: string[];
  links: Array<{ url: string; classification: string; textDomainMismatch?: boolean }>;
  attachments: Array<{ filename: string; riskLevel: string; reason: string }>;
  summary: string;
}

export interface AlertExplainInput {
  id: string;
  title: string;
  message: string;
  severity: string;
  source: string;
  eventType?: string;
  status?: string;
  occurrenceCount?: number;
  metadata?: {
    cveId?: string;
    indicator?: string;
    riskScore?: number;
    engineRatio?: string;
  };
}

export interface AiExplanationResult {
  text: string;
  source: "GEMINI" | "DETERMINISTIC_FALLBACK";
  model: string;
  generatedAt: string;
}

const DEFAULT_MODEL = "gemini-helium";
const INVALID_KEY_COOLDOWN_MS = 5 * 60 * 1000;

export class AiAnalysisService {
  private cachedKey = "";
  private cachedClient: GoogleGenAI | null = null;
  private invalidKey = "";
  private invalidKeyUntil = 0;

  private lastCallAt: string | null = null;
  private lastError: string | null = null;
  private totalCalls = 0;
  private liveSuccesses = 0;
  private fallbackCount = 0;

  private getClient(): GoogleGenAI | null {
    const apiKey = (process.env.GEMINI_API_KEY || "").trim();
    if (!apiKey || /MY_GEMINI_API_KEY|YOUR_.*KEY/i.test(apiKey)) {
      return null;
    }
    if (apiKey === this.invalidKey && Date.now() < this.invalidKeyUntil) {
      return null;
    }
    if (this.cachedClient && this.cachedKey === apiKey) {
      return this.cachedClient;
    }
    this.cachedKey = apiKey;
    this.cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
    return this.cachedClient;
  }

  public isConfigured(): boolean {
    return this.getClient() !== null;
  }

  public getStatus(): AiServiceStatus {
    const configured = this.isConfigured();
    return {
      service: "aiAnalysis",
      configured,
      model: DEFAULT_MODEL,
      mode: configured ? "GEMINI_LIVE" : "DETERMINISTIC_FALLBACK",
      lastCallAt: this.lastCallAt,
      lastError: this.lastError,
      totalCalls: this.totalCalls,
      liveSuccesses: this.liveSuccesses,
      fallbackCount: this.fallbackCount,
    };
  }

  public async generateExplanation(prompt: string, timeoutMs = 6000): Promise<string | null> {
    this.totalCalls += 1;
    this.lastCallAt = new Date().toISOString();

    const client = this.getClient();
    if (!client) {
      this.fallbackCount += 1;
      return null;
    }

    const currentKey = this.cachedKey;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const aiPromise = client.interactions.create({
        model: DEFAULT_MODEL,
        input: prompt,
        system_instruction:
          "You are CyberShield AI, a concise senior SOC threat analyst. Provide clear, factual, actionable security explanations without inventing telemetry or IOCs.",
        generation_config: { thinking_level: "low" },
        store: false,
      });
      const timeoutPromise = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
      });
      const interaction = await Promise.race([aiPromise, timeoutPromise]);
      if (interaction && typeof interaction.output_text === "string" && interaction.output_text.trim()) {
        this.liveSuccesses += 1;
        this.lastError = null;
        return interaction.output_text.trim();
      }
      this.fallbackCount += 1;
      return null;
    } catch (err: any) {
      const msg = String(err?.message || "");
      const status = err?.status || err?.code;
      if (
        status === 400 ||
        status === 403 ||
        msg.includes("API_KEY_INVALID") ||
        msg.includes("API key not valid")
      ) {
        this.invalidKey = currentKey;
        this.invalidKeyUntil = Date.now() + INVALID_KEY_COOLDOWN_MS;
        this.lastError = "GEMINI_API_KEY rejected; using deterministic fallback.";
      } else {
        this.lastError = "Gemini request timed out or unavailable; using deterministic fallback.";
      }
      this.fallbackCount += 1;
      return null;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  public async explainEmailPhishing(analysis: EmailExplainInput): Promise<AiExplanationResult> {
    const flagsText =
      analysis.spoofingFlags.length > 0
        ? analysis.spoofingFlags
            .slice(0, 5)
            .map((f) => `- [${f.severity}] ${f.title}: ${f.evidence}`)
            .join("\n")
        : "None detected";
    const linksText =
      analysis.links.length > 0
        ? analysis.links
            .slice(0, 5)
            .map((l) => `- ${l.url} (${l.classification}${l.textDomainMismatch ? ", anchor mismatch" : ""})`)
            .join("\n")
        : "No external links extracted";
    const attachText =
      analysis.attachments.length > 0
        ? analysis.attachments
            .slice(0, 4)
            .map((a) => `- ${a.filename} (${a.riskLevel}: ${a.reason})`)
            .join("\n")
        : "No attachments";

    const prompt = [
      `Analyze this email phishing scan and write a concise 2-3 sentence SOC explanation plus 1 immediate user action.`,
      `File: ${analysis.filename}`,
      `Verdict: ${analysis.verdict} (Risk Score: ${analysis.riskScore}/100)`,
      `From: ${analysis.headers.fromRaw || analysis.headers.fromAddress || "unknown"}`,
      `Reply-To: ${analysis.headers.replyToAddress || "none"}`,
      `Subject: ${analysis.headers.subject || "none"}`,
      `Authentication: SPF=${analysis.authChecks.spf.status}, DKIM=${analysis.authChecks.dkim.status}, DMARC=${analysis.authChecks.dmarc.status}`,
      `Spoofing Flags:\n${flagsText}`,
      `Urgency Signals: ${analysis.urgencySignals.slice(0, 5).join(", ") || "None"}`,
      `Links:\n${linksText}`,
      `Attachments:\n${attachText}`,
      `Keep it plain text (no markdown headers or code blocks).`,
    ].join("\n");

    const aiText = await this.generateExplanation(prompt, 6500);
    if (aiText) {
      return {
        text: aiText,
        source: "GEMINI",
        model: DEFAULT_MODEL,
        generatedAt: new Date().toISOString(),
      };
    }

    const authIssues: string[] = [];
    if (["FAIL", "SOFTFAIL", "NONE", "PERMERROR"].includes(analysis.authChecks.spf.status)) {
      authIssues.push(`SPF ${analysis.authChecks.spf.status}`);
    }
    if (["FAIL", "NONE", "PERMERROR"].includes(analysis.authChecks.dkim.status)) {
      authIssues.push(`DKIM ${analysis.authChecks.dkim.status}`);
    }
    if (["FAIL", "NONE", "PERMERROR"].includes(analysis.authChecks.dmarc.status)) {
      authIssues.push(`DMARC ${analysis.authChecks.dmarc.status}`);
    }

    const fallbackText = [
      analysis.summary,
      authIssues.length > 0 ? `Authentication gaps detected: ${authIssues.join(", ")}.` : "Email authentication headers did not show major failures.",
      analysis.verdict === "PHISHING"
        ? "Recommended action: Quarantine the message, block the sender domain, and do not click links or open attachments."
        : analysis.verdict === "SUSPICIOUS"
        ? "Recommended action: Verify the sender through an independent out-of-band channel before responding or interacting with embedded links."
        : "Recommended action: No urgent containment needed; continue standard email hygiene.",
    ].join(" ");

    return {
      text: fallbackText,
      source: "DETERMINISTIC_FALLBACK",
      model: DEFAULT_MODEL,
      generatedAt: new Date().toISOString(),
    };
  }

  public async explainSecurityAlert(alert: AlertExplainInput): Promise<AiExplanationResult> {
    const metaLines: string[] = [];
    if (alert.metadata?.cveId) metaLines.push(`CVE: ${alert.metadata.cveId}`);
    if (alert.metadata?.indicator) metaLines.push(`Indicator: ${alert.metadata.indicator}`);
    if (typeof alert.metadata?.riskScore === "number") metaLines.push(`Risk Score: ${alert.metadata.riskScore}/100`);
    if (alert.metadata?.engineRatio) metaLines.push(`Engine Ratio: ${alert.metadata.engineRatio}`);

    const prompt = [
      `Write a concise SOC analyst triage brief (3-4 short plain-text sentences) explaining what this security alert means, likely attacker impact, and the top immediate containment/remediation steps.`,
      `Title: ${alert.title}`,
      `Severity: ${alert.severity}`,
      `Source Module: ${alert.source}`,
      `Event Type: ${alert.eventType || "SECURITY_ALERT"}`,
      `Occurrences: ${alert.occurrenceCount ?? 1}`,
      `Details: ${alert.message}`,
      metaLines.length > 0 ? `Metadata: ${metaLines.join(" | ")}` : "",
      `Do not use markdown headings or fabricate external logs.`,
    ]
      .filter(Boolean)
      .join("\n");

    const aiText = await this.generateExplanation(prompt, 7000);
    if (aiText) {
      return {
        text: aiText,
        source: "GEMINI",
        model: DEFAULT_MODEL,
        generatedAt: new Date().toISOString(),
      };
    }

    const sevAction =
      alert.severity === "CRITICAL"
        ? "Escalate immediately, isolate affected assets or block the indicator at the edge firewall, and verify no lateral movement occurred."
        : alert.severity === "HIGH"
        ? "Investigate promptly, validate the source telemetry and related user activity, and apply targeted blocking or patching."
        : "Review during routine triage, correlate with recent scans or threat intelligence feeds, and mark as acknowledged or false positive once verified.";

    return {
      text: `${alert.severity} alert from ${alert.source}: ${alert.message} ${
        alert.metadata?.cveId ? `Check asset inventory for vulnerability ${alert.metadata.cveId} and prioritize vendor remediation. ` : ""
      }${sevAction}`,
      source: "DETERMINISTIC_FALLBACK",
      model: DEFAULT_MODEL,
      generatedAt: new Date().toISOString(),
    };
  }
}

export const aiAnalysisService = new AiAnalysisService();
