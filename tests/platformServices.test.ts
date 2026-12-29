import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  FEATURE_NAMES,
  LocalMlModelService,
  calculateEntropy,
  extractUrlFeatures,
  trainRandomForestModel,
} from "../server/services/localMlModel";
import { AuditLogService } from "../server/services/auditLogService";
import { AiAnalysisService } from "../server/services/aiAnalysisService";
import { analyzeEmailContent, mapRenderEmailResponseToResult } from "../server/services/emailAnalyzer";

test("Local Random Forest extracts 15 URL features matching features.py schema", () => {
  const feats = extractUrlFeatures("http://192.168.1.100/login/verify-account?id=42");
  assert.equal(Object.keys(feats).length, FEATURE_NAMES.length);
  assert.equal(feats.is_https, 0);
  assert.equal(feats.has_ip_address, 1);
  assert.ok(feats.keyword_count >= 3);
  assert.ok(feats.num_digits > 0);
  assert.ok(feats.entropy > 3.0);
  assert.equal(calculateEntropy(""), 0);
});

test("Local Random Forest achieves strong separation on benign vs phishing URLs and persists model JSON", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-rf-"));
  const modelPath = path.join(tmpDir, "rf.json");
  try {
    const trained = trainRandomForestModel();
    assert.ok(trained.oobAccuracy >= 0.85, `Expected OOB accuracy >= 0.85, got ${trained.oobAccuracy}`);
    assert.equal(trained.trees.length, 51);

    const svc = new LocalMlModelService(modelPath);
    assert.ok(fs.existsSync(modelPath), "Model artifact JSON should be persisted");

    const benign = svc.predictUrl("https://www.wikipedia.org/wiki/Security");
    assert.equal(benign.isPhishing, false);
    assert.equal(benign.classification, "SAFE");

    const phish = svc.predictUrl("http://192.168.1.9/paypal-security-update.verify-account.tk/login");
    assert.equal(phish.isPhishing, true);
    assert.ok(phish.phishingProbability >= 65);
    assert.equal(phish.totalTrees, 51);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("AuditLogService persists entries atomically across restarts and supports filtering", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-audit-"));
  const auditPath = path.join(tmpDir, "audit_logs.json");
  try {
    const svc1 = new AuditLogService(auditPath, true);
    svc1.record({
      actor: "alice@example.com",
      service: "PHISHING",
      action: "URL_SCANNED",
      severity: "CRITICAL",
      summary: "Detected phishing URL",
    });
    svc1.record({
      actor: "bob@example.com",
      service: "ALERTS",
      action: "ALERT_ACKNOWLEDGED",
      severity: "INFO",
      summary: "Acknowledged alert 1",
    });
    svc1.flushSync();

    // Reload from disk in a fresh instance
    const svc2 = new AuditLogService(auditPath, true);
    assert.equal(svc2.query().length, 2);
    assert.equal(svc2.query({ service: "PHISHING" }).length, 1);
    assert.equal(svc2.query({ actor: "bob@example.com" }).length, 1);
    assert.equal(svc2.query({ search: "phishing" }).length, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("AiAnalysisService falls back cleanly when GEMINI_API_KEY is absent", async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  try {
    const ai = new AiAnalysisService();
    assert.equal(ai.isConfigured(), false);

    const emailRes = await ai.explainEmailPhishing({
      filename: "test.eml",
      verdict: "PHISHING",
      riskScore: 92,
      headers: { fromAddress: "spoof@bad.example", subject: "Urgent Payroll Reset" },
      authChecks: {
        spf: { status: "FAIL" },
        dkim: { status: "NONE" },
        dmarc: { status: "FAIL" },
      },
      spoofingFlags: [{ type: "DISPLAY_NAME_BRAND_SPOOF", severity: "CRITICAL", title: "Brand spoof", evidence: "PayPal" }],
      urgencySignals: ["urgent"],
      links: [{ url: "http://evil.example/login", classification: "PHISHING" }],
      attachments: [],
      summary: "High-risk spoofed email.",
    });
    assert.equal(emailRes.source, "DETERMINISTIC_FALLBACK");
    assert.ok(emailRes.text.includes("SPF FAIL"));

    const alertRes = await ai.explainSecurityAlert({
      id: "alt_1",
      title: "Critical Vulnerability",
      message: "Exploited CVE detected",
      severity: "CRITICAL",
      source: "LIVE_FEED_PIPELINE",
      metadata: { cveId: "CVE-2026-1234" },
    });
    assert.equal(alertRes.source, "DETERMINISTIC_FALLBACK");
    assert.ok(alertRes.text.includes("CVE-2026-1234"));
  } finally {
    if (prevKey !== undefined) process.env.GEMINI_API_KEY = prevKey;
  }
});

test("mapRenderEmailResponseToResult maps CyberShield Render Email API payload accurately", async () => {
  const rawEmail = [
    'From: "PayPal Security" <alert@evil-paypal.tk>',
    "Reply-To: collector@evil.xyz",
    "To: victim@example.com",
    "Subject: Urgent: Account Suspended",
    "Authentication-Results: spf=fail dkim=fail dmarc=fail",
    "",
    "Verify at http://paypal-verify.evil-paypal.tk/login",
  ].join("\n");

  const localBaseline = await analyzeEmailContent(rawEmail, "sample.eml", "tester@example.com", false);
  const mapped = mapRenderEmailResponseToResult(
    {
      verdict: "PHISHING",
      risk_score: 95,
      subject: "Urgent: Account Suspended",
      from_display_name: "PayPal Security",
      from_email: "alert@evil-paypal.tk",
      sender_domain: "evil-paypal.tk",
      reply_to: "collector@evil.xyz",
      return_path: "",
      reply_to_mismatch: true,
      spoofing_flags: ["Display name mentions 'PAYPAL', but sender domain is 'evil-paypal.tk'."],
      auth: {
        SPF: "FAIL",
        DKIM: "NOT FOUND",
        DMARC: "FAIL",
        spf_dns_record: "None found",
        dmarc_dns_record: "v=DMARC1; p=reject",
      },
      extracted_urls: ["http://paypal-verify.evil-paypal.tk/login"],
      attachments: [
        {
          filename: "invoice.pdf.exe",
          size_bytes: 2048,
          sha256: "abc123def456",
          content_type: "application/octet-stream",
        },
      ],
    },
    localBaseline,
    240
  );

  assert.equal(mapped.verdict, "PHISHING");
  assert.equal(mapped.riskScore, 95);
  assert.equal(mapped.authChecks.spf.status, "FAIL");
  assert.equal(mapped.authChecks.spf.dnsRecordFound, false);
  assert.equal(mapped.authChecks.dkim.status, "NONE");
  assert.equal(mapped.authChecks.dmarc.dnsRecordFound, true);
  assert.equal(mapped.authChecks.dmarc.policy, "reject");
  assert.equal(mapped.spoofingFlags.length, 2);
  assert.equal(mapped.links[0].url, "http://paypal-verify.evil-paypal.tk/login");
  assert.equal(mapped.attachments[0].riskLevel, "CRITICAL");
  assert.equal(mapped.attachments[0].sizeBytes, 2048);
  assert.equal(mapped.attachments[0].sha256, "abc123def456");
  assert.equal(mapped.renderEngine?.status, "ONLINE");
  assert.equal(mapped.renderEngine?.latencyMs, 240);
});
