import axios from "axios";
import { EventEmitter } from "events";
import { normalizeAlertTitle } from "./alertService";

export interface PipelineFeedStat {
  id: "CISA" | "SPAMHAUS" | "FEODO" | "OPENPHISH" | "URLHAUS" | "VIRUSTOTAL";
  name: string;
  endpoint: string;
  mode: "LIVE" | "KEY_REQUIRED" | "DISABLED";
  status: "IDLE" | "RUNNING" | "SYNCED" | "DEGRADED" | "STANDBY";
  lastRun: string | null;
  lastLatencyMs: number | null;
  ingestedCount: number;
  totalIngested: number;
  lastError: string | null;
}

export interface PipelineRunLog {
  id: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  trigger: "AUTO" | "MANUAL" | "STARTUP";
  addedCount: number;
  feedResults: Array<{ id: string; status: string; added: number; latencyMs: number; error?: string }>;
}

export interface PipelineStatus {
  enabled: boolean;
  isRunning: boolean;
  intervalMinutes: number;
  totalCycles: number;
  totalIngested: number;
  lastCycleAt: string | null;
  nextCycleAt: string | null;
  feeds: PipelineFeedStat[];
  recentLogs: PipelineRunLog[];
}

export class FeedPipelineManager extends EventEmitter {
  private enabled = true;
  private isRunning = false;
  private intervalMinutes = 15;
  private totalCycles = 0;
  private totalIngested = 0;
  private lastCycleAt: string | null = null;
  private nextCycleAt: string | null = null;
  private timer: NodeJS.Timeout | null = null;
  private recentLogs: PipelineRunLog[] = [];
  private feedStats: Record<PipelineFeedStat["id"], PipelineFeedStat>;

  private getThreatList: () => any[];
  private onIngestedItems: (items: any[]) => void;

  constructor(
    getThreatList: () => any[],
    onIngestedItems: (items: any[]) => void
  ) {
    super();
    this.getThreatList = getThreatList;
    this.onIngestedItems = onIngestedItems;

    this.feedStats = {
      CISA: {
        id: "CISA",
        name: "CISA Known Exploited Vulnerabilities",
        endpoint: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        mode: "LIVE",
        status: "IDLE",
        lastRun: null,
        lastLatencyMs: null,
        ingestedCount: 0,
        totalIngested: 0,
        lastError: null,
      },
      SPAMHAUS: {
        id: "SPAMHAUS",
        name: "Spamhaus DROP High-Risk Netblocks",
        endpoint: "https://www.spamhaus.org/drop/drop.txt",
        mode: "LIVE",
        status: "IDLE",
        lastRun: null,
        lastLatencyMs: null,
        ingestedCount: 0,
        totalIngested: 0,
        lastError: null,
      },
      URLHAUS: {
        id: "URLHAUS",
        name: "abuse.ch URLhaus Recent Malware URLs",
        endpoint: "https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv",
        mode: process.env.URLHAUS_AUTH_KEY ? "LIVE" : "KEY_REQUIRED",
        status: process.env.URLHAUS_AUTH_KEY ? "IDLE" : "STANDBY",
        lastRun: null,
        lastLatencyMs: null,
        ingestedCount: 0,
        totalIngested: 0,
        lastError: process.env.URLHAUS_AUTH_KEY ? null : "URLHAUS_AUTH_KEY not configured (keyless exports retired by abuse.ch)",
      },
      FEODO: {
        id: "FEODO",
        name: "abuse.ch Feodo Tracker Botnet C2 IPs",
        endpoint: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        mode: "LIVE",
        status: "IDLE",
        lastRun: null,
        lastLatencyMs: null,
        ingestedCount: 0,
        totalIngested: 0,
        lastError: null,
      },
      OPENPHISH: {
        id: "OPENPHISH",
        name: "OpenPhish Community Active Phishing URLs",
        endpoint: "https://openphish.com/feed.txt",
        mode: "LIVE",
        status: "IDLE",
        lastRun: null,
        lastLatencyMs: null,
        ingestedCount: 0,
        totalIngested: 0,
        lastError: null,
      },
      VIRUSTOTAL: {
        id: "VIRUSTOTAL",
        name: "VirusTotal v3 Multi-Engine Feed",
        endpoint: "https://www.virustotal.com/api/v3/files",
        mode: process.env.VIRUSTOTAL_API_KEY ? "LIVE" : "KEY_REQUIRED",
        status: process.env.VIRUSTOTAL_API_KEY ? "SYNCED" : "STANDBY",
        lastRun: null,
        lastLatencyMs: null,
        ingestedCount: 0,
        totalIngested: 0,
        lastError: process.env.VIRUSTOTAL_API_KEY ? null : "VIRUSTOTAL_API_KEY not configured (on-demand fallback active)",
      },
    };
  }

  public startScheduler(): void {
    this.clearTimer();
    if (!this.enabled) {
      this.nextCycleAt = null;
      return;
    }
    const ms = this.intervalMinutes * 60 * 1000;
    this.nextCycleAt = new Date(Date.now() + ms).toISOString();
    this.timer = setInterval(() => {
      this.runCycle("AUTO").catch(() => {});
    }, ms);
  }

  private clearTimer(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  public configure(opts: { enabled?: boolean; intervalMinutes?: number }): PipelineStatus {
    if (typeof opts.enabled === "boolean") {
      this.enabled = opts.enabled;
    }
    if (typeof opts.intervalMinutes === "number" && [1, 5, 15, 30, 60].includes(opts.intervalMinutes)) {
      this.intervalMinutes = opts.intervalMinutes;
    }
    this.startScheduler();
    const status = this.getStatus();
    this.emit("status", status);
    return status;
  }

  public getStatus(): PipelineStatus {
    this.feedStats.VIRUSTOTAL.mode = process.env.VIRUSTOTAL_API_KEY ? "LIVE" : "KEY_REQUIRED";
    this.feedStats.URLHAUS.mode = process.env.URLHAUS_AUTH_KEY ? "LIVE" : "KEY_REQUIRED";
    return {
      enabled: this.enabled,
      isRunning: this.isRunning,
      intervalMinutes: this.intervalMinutes,
      totalCycles: this.totalCycles,
      totalIngested: this.totalIngested,
      lastCycleAt: this.lastCycleAt,
      nextCycleAt: this.nextCycleAt,
      feeds: Object.values(this.feedStats),
      recentLogs: this.recentLogs.slice(0, 12),
    };
  }

  public async runCycle(trigger: "AUTO" | "MANUAL" | "STARTUP" = "MANUAL"): Promise<{ addedItems: any[]; status: PipelineStatus }> {
    if (this.isRunning) {
      return { addedItems: [], status: this.getStatus() };
    }
    this.isRunning = true;
    const cycleStart = Date.now();
    const startedAt = new Date(cycleStart).toISOString();
    this.emit("status", this.getStatus());

    const existingIndicators = new Set(
      this.getThreatList().map((i) => String(i.indicator || "").toLowerCase())
    );
    const addedItems: any[] = [];
    const feedResults: PipelineRunLog["feedResults"] = [];

    const tasks: Array<Promise<{ items: any[]; latencyMs: number }>> = [
      this.pullCisaKev(),
      this.pullSpamhausDrop(),
      this.pullFeodoTracker(),
      this.pullOpenPhish(),
    ];
    const feedIds: Array<"CISA" | "SPAMHAUS" | "FEODO" | "OPENPHISH" | "URLHAUS"> = [
      "CISA",
      "SPAMHAUS",
      "FEODO",
      "OPENPHISH",
    ];
    if (process.env.URLHAUS_AUTH_KEY) {
      tasks.push(this.pullUrlHaus());
      feedIds.push("URLHAUS");
    } else {
      this.feedStats.URLHAUS.mode = "KEY_REQUIRED";
      this.feedStats.URLHAUS.status = "STANDBY";
      this.feedStats.URLHAUS.lastError = "URLHAUS_AUTH_KEY not configured (keyless exports retired by abuse.ch)";
    }

    const settled = await Promise.allSettled(tasks);

    settled.forEach((result, idx) => {
      const fid = feedIds[idx];
      if (result.status === "fulfilled") {
        const { items, latencyMs } = result.value;
        let newlyAdded = 0;
        for (const item of items) {
          const key = String(item.indicator || "").toLowerCase();
          if (key && !existingIndicators.has(key)) {
            existingIndicators.add(key);
            addedItems.push(item);
            newlyAdded++;
          }
        }
        this.feedStats[fid].status = "SYNCED";
        this.feedStats[fid].lastRun = new Date().toISOString();
        this.feedStats[fid].lastLatencyMs = latencyMs;
        this.feedStats[fid].ingestedCount = newlyAdded;
        this.feedStats[fid].totalIngested += newlyAdded;
        this.feedStats[fid].lastError = null;
        feedResults.push({ id: fid, status: "SYNCED", added: newlyAdded, latencyMs });
      } else {
        const errMsg = result.reason?.message || "Upstream feed unreachable";
        this.feedStats[fid].status = "DEGRADED";
        this.feedStats[fid].lastRun = new Date().toISOString();
        this.feedStats[fid].lastError = errMsg.slice(0, 120);
        feedResults.push({ id: fid, status: "DEGRADED", added: 0, latencyMs: 0, error: errMsg.slice(0, 120) });
      }
    });

    if (addedItems.length > 0) {
      this.onIngestedItems(addedItems);
      this.totalIngested += addedItems.length;
    }

    const cycleEnd = Date.now();
    this.totalCycles++;
    this.lastCycleAt = new Date(cycleEnd).toISOString();
    if (this.enabled) {
      this.nextCycleAt = new Date(cycleEnd + this.intervalMinutes * 60 * 1000).toISOString();
    }

    const logEntry: PipelineRunLog = {
      id: `run_${cycleEnd}`,
      startedAt,
      completedAt: this.lastCycleAt,
      durationMs: cycleEnd - cycleStart,
      trigger,
      addedCount: addedItems.length,
      feedResults,
    };
    this.recentLogs.unshift(logEntry);
    if (this.recentLogs.length > 20) {
      this.recentLogs = this.recentLogs.slice(0, 20);
    }

    this.isRunning = false;
    const finalStatus = this.getStatus();
    this.emit("cycle", { addedItems, log: logEntry, status: finalStatus });
    this.emit("status", finalStatus);
    return { addedItems, status: finalStatus };
  }

  private async pullCisaKev(): Promise<{ items: any[]; latencyMs: number }> {
    this.feedStats.CISA.status = "RUNNING";
    const t0 = Date.now();
    const resp = await axios.get(this.feedStats.CISA.endpoint, {
      timeout: 8000,
      headers: { "User-Agent": "CyberShield-FeedPipeline/2.0" },
    });
    const latencyMs = Date.now() - t0;
    const vulns = Array.isArray(resp.data?.vulnerabilities) ? resp.data.vulnerabilities : [];
    // Take newest 8 entries by dateAdded descending
    const sorted = [...vulns].sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || ""))).slice(0, 8);
    const nowIso = new Date().toISOString();
    const items = sorted.map((v: any) => {
      const desc = String(v.shortDescription || "Actively exploited vulnerability listed in CISA KEV.");
      const isCritical =
        v.knownRansomwareCampaignUse === "Known" ||
        /remote code execution|sql injection|authentication bypass|unauthenticated/i.test(desc);
      return {
        id: `cisa_live_${String(v.cveID).toLowerCase().replace(/[^a-z0-9]/g, "_")}`,
        source: "CISA Known Exploited Vulnerabilities",
        sourceOrigin: {
          name: "CISA Known Exploited Vulnerabilities (KEV)",
          type: "CISA",
          endpoint: this.feedStats.CISA.endpoint,
          externalUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(String(v.cveID))}`,
          attribution: "CISA (US DHS) — Automated Background Pipeline",
          ingestionMethod: "Live Scheduled JSON Sync",
          ingestedAt: nowIso,
          rawId: v.cveID,
        },
        indicatorType: "CVE",
        indicator: v.cveID,
        indicators: [v.cveID, v.vendorProject, v.product].filter(Boolean),
        threatName: normalizeAlertTitle(`${v.vendorProject || ""} ${v.product || ""} — ${v.vulnerabilityName || v.cveID}`),
        severity: isCritical ? "CRITICAL" : "HIGH",
        description: desc,
        cveId: v.cveID,
        publishedAt: v.dateAdded || nowIso.split("T")[0],
        updatedAt: nowIso.split("T")[0],
        cisaDetails: {
          vendorProject: v.vendorProject,
          product: v.product,
          requiredAction: v.requiredAction || "Apply vendor patch immediately per CISA guidance.",
          knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || "Unknown",
        },
      };
    });
    return { items, latencyMs };
  }

  private async pullSpamhausDrop(): Promise<{ items: any[]; latencyMs: number }> {
    this.feedStats.SPAMHAUS.status = "RUNNING";
    const t0 = Date.now();
    const resp = await axios.get(this.feedStats.SPAMHAUS.endpoint, {
      timeout: 8000,
      responseType: "text",
      headers: { "User-Agent": "CyberShield-FeedPipeline/2.0" },
    });
    const latencyMs = Date.now() - t0;
    const lines = String(resp.data || "")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith(";"))
      .slice(0, 6);
    const nowIso = new Date().toISOString();

    const items = lines.map((line) => {
      const [cidrRaw, sblRaw] = line.split(";").map((s) => s.trim());
      const sbl = sblRaw || "SBL";
      return {
        id: `spamhaus_${cidrRaw.replace(/[^a-zA-Z0-9]/g, "_")}`,
        source: "Spamhaus DROP",
        sourceOrigin: {
          name: "Spamhaus Don't Route Or Peer (DROP)",
          type: "ALIENVAULT",
          endpoint: this.feedStats.SPAMHAUS.endpoint,
          externalUrl: "https://www.spamhaus.org/drop/",
          attribution: "The Spamhaus Project — Automated Background Pipeline",
          ingestionMethod: "Live Scheduled Blocklist Sync",
          ingestedAt: nowIso,
          rawId: sbl,
        },
        indicatorType: "IP",
        indicator: cidrRaw,
        indicators: [cidrRaw, sbl, "Hijacked Netblock"],
        threatName: `Spamhaus DROP Netblock ${cidrRaw} (${sbl})`,
        severity: "HIGH",
        description: `Verified hijacked or malicious-controlled CIDR range (${cidrRaw}) listed on Spamhaus DROP (${sbl}). Drop inbound/outbound routing at perimeter.`,
        publishedAt: nowIso.split("T")[0],
        updatedAt: nowIso.split("T")[0],
      };
    });
    return { items, latencyMs };
  }

  private async pullUrlHaus(): Promise<{ items: any[]; latencyMs: number }> {
    const authKey = (process.env.URLHAUS_AUTH_KEY || "").trim();
    if (!authKey) {
      throw new Error("URLHAUS_AUTH_KEY not configured");
    }
    this.feedStats.URLHAUS.status = "RUNNING";
    const t0 = Date.now();
    const url = `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(authKey)}/recent.csv`;
    const resp = await axios.get(url, {
      timeout: 8000,
      responseType: "text",
      headers: { "User-Agent": "CyberShield-FeedPipeline/2.0" },
    });
    const latencyMs = Date.now() - t0;
    const text = String(resp.data || "");
    const lines = text.split("\n").filter((l) => l && !l.startsWith("#")).slice(0, 8);
    const nowIso = new Date().toISOString();

    const items: any[] = [];
    for (const line of lines) {
      // CSV format: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
      const cols = line.split('","').map((c) => c.replace(/^"|"$/g, ""));
      if (cols.length < 6) continue;
      const [id, dateAdded, badUrl, urlStatus, , threat, tagsRaw, refLink] = cols;
      if (!badUrl || !/^https?:\/\//i.test(badUrl)) continue;
      const tags = tagsRaw && tagsRaw !== "None" ? tagsRaw.split(",").map((t) => t.trim()).filter(Boolean) : [];
      items.push({
        id: `urlhaus_${id}`,
        source: "abuse.ch URLhaus",
        sourceOrigin: {
          name: "abuse.ch URLhaus Live Feed",
          type: "URLHAUS",
          endpoint: this.feedStats.URLHAUS.endpoint,
          externalUrl: refLink && /^https?:\/\//i.test(refLink) ? refLink : "https://urlhaus.abuse.ch/browse/",
          attribution: "abuse.ch URLhaus — Automated Background Pipeline",
          ingestionMethod: "Live Scheduled CSV Sync",
          ingestedAt: nowIso,
          rawId: id,
        },
        indicatorType: "DOMAIN",
        indicator: badUrl.slice(0, 140),
        indicators: [badUrl.slice(0, 100), threat || "malware_download", ...tags.slice(0, 3)].filter(Boolean),
        threatName: `URLhaus Active Malware Distribution (${threat || "payload"})`,
        severity: urlStatus === "online" ? "HIGH" : "MEDIUM",
        description: `Live malware delivery URL reported via abuse.ch URLhaus (status: ${urlStatus || "active"}). Tags: ${tags.join(", ") || "malware"}.`,
        publishedAt: (dateAdded || nowIso).split(" ")[0],
        updatedAt: nowIso.split("T")[0],
      });
    }
    return { items, latencyMs };
  }

  private async pullFeodoTracker(): Promise<{ items: any[]; latencyMs: number }> {
    this.feedStats.FEODO.status = "RUNNING";
    const t0 = Date.now();
    const resp = await axios.get(this.feedStats.FEODO.endpoint, {
      timeout: 8000,
      headers: { "User-Agent": "CyberShield-FeedPipeline/2.0" },
    });
    const latencyMs = Date.now() - t0;
    const rows = Array.isArray(resp.data) ? resp.data.slice(0, 6) : [];
    const nowIso = new Date().toISOString();

    const items = rows
      .filter((r: any) => r?.ip_address)
      .map((r: any) => ({
        id: `feodo_${String(r.ip_address).replace(/[^a-z0-9]/g, "_")}_${r.port || 0}`,
        source: "abuse.ch Feodo Tracker",
        sourceOrigin: {
          name: "abuse.ch Feodo Tracker Botnet C2 Feed",
          type: "ALIENVAULT",
          endpoint: this.feedStats.FEODO.endpoint,
          externalUrl: "https://feodotracker.abuse.ch/browse/",
          attribution: "abuse.ch Feodo Tracker — Automated Background Pipeline",
          ingestionMethod: "Live Scheduled JSON Blocklist",
          ingestedAt: nowIso,
          rawId: `${r.ip_address}:${r.port || ""}`,
        },
        indicatorType: "IP",
        indicator: String(r.ip_address),
        indicators: [String(r.ip_address), `Port ${r.port || "N/A"}`, r.malware || "Botnet C2", r.as_name || ""].filter(Boolean),
        threatName: `Active ${r.malware || "Botnet"} C2 Server (${r.ip_address}:${r.port || "tcp"})`,
        severity: r.status === "online" ? "CRITICAL" : "HIGH",
        description: `Verified botnet command-and-control IP tracked by abuse.ch Feodo Tracker. ASN: ${r.as_name || "Unknown"} (${r.country || "N/A"}). First seen: ${r.first_seen || "recent"}.`,
        publishedAt: (r.first_seen || nowIso).split(" ")[0],
        updatedAt: nowIso.split("T")[0],
      }));
    return { items, latencyMs };
  }

  private async pullOpenPhish(): Promise<{ items: any[]; latencyMs: number }> {
    this.feedStats.OPENPHISH.status = "RUNNING";
    const t0 = Date.now();
    const resp = await axios.get(this.feedStats.OPENPHISH.endpoint, {
      timeout: 8000,
      responseType: "text",
      headers: { "User-Agent": "CyberShield-FeedPipeline/2.0" },
    });
    const latencyMs = Date.now() - t0;
    const urls = String(resp.data || "")
      .split("\n")
      .map((u) => u.trim())
      .filter((u) => /^https?:\/\//i.test(u))
      .slice(0, 6);
    const nowIso = new Date().toISOString();

    const items = urls.map((u, i) => {
      let host = u;
      try {
        host = new URL(u).hostname;
      } catch {}
      return {
        id: `openphish_${Buffer.from(u).toString("base64").replace(/[^a-zA-Z0-9]/g, "").slice(0, 14)}_${i}`,
        source: "OpenPhish Community Feed",
        sourceOrigin: {
          name: "OpenPhish Active Phishing Feed",
          type: "CERTSTREAM",
          endpoint: this.feedStats.OPENPHISH.endpoint,
          externalUrl: "https://openphish.com/",
          attribution: "OpenPhish Community — Automated Background Pipeline",
          ingestionMethod: "Live Scheduled Text Stream",
          ingestedAt: nowIso,
          rawId: host,
        },
        indicatorType: "DOMAIN",
        indicator: u.slice(0, 140),
        indicators: [host, u.slice(0, 90)],
        threatName: `Active Phishing Endpoint: ${host}`,
        severity: "HIGH",
        description: `Verified active phishing URL ingested from the OpenPhish community feed. Recommend immediate DNS/proxy blocklisting.`,
        publishedAt: nowIso.split("T")[0],
        updatedAt: nowIso.split("T")[0],
      };
    });
    return { items, latencyMs };
  }
}
