import test from "node:test";
import assert from "node:assert/strict";
import {
  AlertManager,
  normalizeAlertTitle,
} from "../server/services/alertService";
import {
  WebhookService,
  buildDiscordEmbedPayload,
  buildSlackBlockKitPayload,
  maskWebhookUrl,
  validateWebhookUrl,
} from "../server/services/webhookService";
import { resolveVerifiedRequestActor } from "../server/middleware/firebaseTokenVerifier";
import { buildAuditPdfFilename, sanitizePdfText } from "../src/utils/alertsPdfExport";

test("Alert title normalization collapses duplicated ServiceNow vendor/product tokens without mid-word truncation", () => {
  const normalizedTruncated = normalizeAlertTitle(
    "ServiceNow ServiceNow AI Platform — ServiceNow AI Platform Unsafe Reflection Vu"
  );
  assert.equal(normalizedTruncated, "ServiceNow AI Platform — Unsafe Reflection Vu");

  const fullTitle =
    "Live Feed Alert: ServiceNow ServiceNow AI Platform — ServiceNow AI Platform Unsafe Reflection Vulnerability";
  const normalizedFull = normalizeAlertTitle(fullTitle);
  assert.equal(
    normalizedFull,
    "Live Feed Alert: ServiceNow AI Platform — Unsafe Reflection Vulnerability"
  );
  assert.ok(normalizedFull.endsWith("Vulnerability"), "Must preserve full title without 96-char slice");
});

test("Webhook URL SSRF validator rejects unsafe URLs and allows valid Discord/Slack endpoints", () => {
  const blockedUrls = [
    "http://discord.com/api/webhooks/123456789/abcdefghijk",
    "http://127.0.0.1/api/webhooks/1/a",
    "https://127.0.0.1/api/webhooks/123456/abcdefghijk",
    "http://169.254.169.254/latest/meta-data",
    "https://evil.com/api/webhooks/1/a",
    "https://discord.com/api/other/123456",
    "https://discord.com/api/webhooks/123456/abcdefghijk?wait=true",
    "https://user:pass@discord.com/api/webhooks/123456/abcdefghijk",
    "https://hooks.slack.com/services/bad/path",
  ];

  for (const url of blockedUrls) {
    assert.equal(validateWebhookUrl(url).valid, false, `Should reject unsafe URL: ${url}`);
  }

  const validDiscord = validateWebhookUrl(
    "https://discord.com/api/webhooks/123456789012/AbCdEfGhIjKlMnOpQrStUvWx",
    "discord"
  );
  assert.equal(validDiscord.valid, true);
  assert.equal(validDiscord.channel, "discord");

  const validSlack = validateWebhookUrl(
    "https://hooks.slack.com/services/T01234567/B89012345/AbCdEfGhIjKlMnOpQrSt",
    "slack"
  );
  assert.equal(validSlack.valid, true);
  assert.equal(validSlack.channel, "slack");
});

test("Secret masking hides raw webhook tokens and preserves untouched secrets on Admin save", async () => {
  const discordSecret = "https://discord.com/api/webhooks/123456789012/SuperSecretTokenXYZ9";
  const slackSecret = "https://hooks.slack.com/services/T00ALPHA1/B00BETA2/SecretSlackKey99XY";

  const ws = new WebhookService({
    httpPost: async () => ({ status: 204 }),
  });

  await ws.updateConfig(
    {
      alertThreshold: "HIGH",
      discordWebhookUrl: discordSecret,
      slackWebhookUrl: slackSecret,
    },
    "abhirajcsecec@gmail.com"
  );

  // Guest gets configured flags only, no masked preview
  const guestView = ws.getPublicConfig("guest");
  assert.equal(guestView.discord.configured, true);
  assert.equal(guestView.discord.maskedUrl, "");
  assert.equal(guestView.slack.maskedUrl, "");

  // Analyst/Admin gets masked previews without raw tokens
  const analystView = ws.getPublicConfig("analyst");
  assert.ok(analystView.discord.maskedUrl.includes("…"));
  assert.ok(!analystView.discord.maskedUrl.includes("SuperSecretToken"));
  assert.ok(analystView.slack.maskedUrl.includes("…"));
  assert.ok(!analystView.slack.maskedUrl.includes("SecretSlackKey"));
  assert.equal(maskWebhookUrl(discordSecret), analystView.discord.maskedUrl);

  // Untouched masked values preserve original secret on save
  await ws.updateConfig(
    {
      alertThreshold: "CRITICAL",
      discordWebhookUrl: analystView.discord.maskedUrl,
      slackWebhookUrl: analystView.slack.maskedUrl,
    },
    "abhirajcsecec@gmail.com"
  );
  assert.equal(ws.getRawConfigForServer().discordWebhookUrl, discordSecret);
  assert.equal(ws.getRawConfigForServer().slackWebhookUrl, slackSecret);
  assert.equal(ws.getRawConfigForServer().alertThreshold, "CRITICAL");

  // Explicit clear flag removes webhook
  await ws.updateConfig({ clearDiscord: true }, "abhirajcsecec@gmail.com");
  assert.equal(ws.getRawConfigForServer().discordWebhookUrl, "");
  assert.equal(ws.getRawConfigForServer().slackWebhookUrl, slackSecret);
});

test("AlertManager deduplication & threshold filtering prevent webhook floods and format safe payloads", async () => {
  const deliveries: Array<{ url: string; body: any }> = [];
  const ws = new WebhookService({
    httpPost: async (url, body) => {
      deliveries.push({ url, body });
      return { status: 204 };
    },
  });

  await ws.updateConfig(
    {
      alertThreshold: "HIGH",
      discordWebhookUrl: "https://discord.com/api/webhooks/123456789012/SecretTokenHere1234",
      slackWebhookUrl: "https://hooks.slack.com/services/T01234567/B89012345/SecretSlackToken12",
    },
    "abhirajcsecec@gmail.com"
  );

  const mgr = new AlertManager({ webhookService: ws, scanDedupeWindowMs: 60_000 });

  // MEDIUM alert skipped when threshold is HIGH
  mgr.ingestAlert({
    eventType: "PHISHING_DETECTED",
    severity: "MEDIUM",
    title: "Medium alert test",
    message: "Should be filtered by HIGH threshold",
    source: "PHISHING_DETECTION",
    metadata: { indicator: "https://example.test/med" },
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(deliveries.length, 0);

  // First CRITICAL alert sends to both Discord + Slack with safe escaping
  const maliciousText = "Bad <script> <!channel> <!everyone> @here target";
  const first = mgr.ingestAlert({
    eventType: "PHISHING_DETECTED",
    severity: "CRITICAL",
    title: maliciousText,
    message: maliciousText,
    source: "PHISHING_DETECTION",
    metadata: { indicator: "https://evil.example/login" },
  });
  assert.equal(first.deduplicated, false);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(deliveries.length, 2);

  // Duplicate CRITICAL alert within 60s increments occurrenceCount and sends 0 extra webhooks
  const second = mgr.ingestAlert({
    eventType: "PHISHING_DETECTED",
    severity: "CRITICAL",
    title: maliciousText,
    message: maliciousText,
    source: "PHISHING_DETECTION",
    metadata: { indicator: "https://evil.example/login" },
  });
  assert.equal(second.deduplicated, true);
  assert.equal(second.alert.occurrenceCount, 2);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(deliveries.length, 2);

  // Verify Discord & Slack payload safety
  const discordPayload = buildDiscordEmbedPayload(first.alert);
  assert.deepEqual(discordPayload.allowed_mentions, { parse: [] });
  assert.ok(discordPayload.embeds[0].title.length <= 256);

  const slackPayload = buildSlackBlockKitPayload(first.alert);
  assert.ok(!slackPayload.text.includes("<!channel>"));
  assert.ok(!slackPayload.text.includes("<!everyone>"));
  assert.ok(slackPayload.text.includes("&lt;!channel&gt;"));
});

test("RBAC verifier rejects spoofed X-User-Email without valid Firebase ID token", async () => {
  const spoofedReq = {
    headers: {
      "x-user-email": "abhirajcsecec@gmail.com",
    },
  } as any;

  const spoofActor = await resolveVerifiedRequestActor(spoofedReq);
  assert.equal(spoofActor.authenticated, false);
  assert.equal(spoofActor.role, "guest");
  assert.equal(spoofActor.isAdmin, false);

  const analystReq = {
    headers: { authorization: "Bearer valid-analyst-jwt" },
  } as any;
  const analystActor = await resolveVerifiedRequestActor(analystReq, async () => ({
    uid: "u2",
    email: "soc.analyst@example.com",
  }));
  assert.equal(analystActor.authenticated, true);
  assert.equal(analystActor.role, "analyst");
  assert.equal(analystActor.isAdmin, false);

  const adminReq = {
    headers: { authorization: "Bearer valid-admin-jwt" },
  } as any;
  const adminActor = await resolveVerifiedRequestActor(adminReq, async () => ({
    uid: "u1",
    email: "abhirajcsecec@gmail.com",
  }));
  assert.equal(adminActor.authenticated, true);
  assert.equal(adminActor.role, "admin");
  assert.equal(adminActor.isAdmin, true);
});

test("PDF audit helpers sanitize special Unicode glyphs and build filter-aware filenames", () => {
  const clean = sanitizePdfText("ServiceNow AI Platform — Unsafe Reflection… \u0007");
  assert.equal(clean, "ServiceNow AI Platform -- Unsafe Reflection...");

  const fileFiltered = buildAuditPdfFilename({ severity: "CRITICAL", status: "NEW" });
  assert.match(fileFiltered, /^CyberShield_Audit_CRITICAL_NEW_\d{4}-\d{2}-\d{2}\.pdf$/);

  const fileAll = buildAuditPdfFilename({ severity: "ALL", status: "ALL" });
  assert.match(fileAll, /^CyberShield_Audit_\d{4}-\d{2}-\d{2}\.pdf$/);
});

test("Normal signed-in users configure isolated personal Discord/Slack webhooks while guests stay locked", async () => {
  const deliveries: Array<{ url: string; body: any }> = [];
  const ws = new WebhookService({
    httpPost: async (url, body) => {
      deliveries.push({ url, body });
      return { status: 204 };
    },
  });

  const adminDiscord = "https://discord.com/api/webhooks/111111111111/AdminSecretToken0001";
  const aliceDiscord = "https://discord.com/api/webhooks/222222222222/AliceSecretToken0002";
  const bobSlack = "https://hooks.slack.com/services/T00BOB001/B00BOB002/BobSecretKey0003";

  await ws.updateConfig({ alertThreshold: "CRITICAL", discordWebhookUrl: adminDiscord }, "abhirajcsecec@gmail.com");
  await ws.updateUserConfig({ alertThreshold: "MEDIUM", discordWebhookUrl: aliceDiscord }, "alice@example.com");
  await ws.updateUserConfig({ alertThreshold: "HIGH", slackWebhookUrl: bobSlack }, "bob@example.com");

  // Guest stays locked with no secret or configured leak
  const guestCfg = ws.getPublicConfigForActor({ role: "guest", email: null });
  assert.equal(guestCfg.scope, "locked");
  assert.equal(guestCfg.discord.configured, false);
  assert.equal(guestCfg.discord.maskedUrl, "");

  // Alice sees only her personal Discord config (not Admin's, not Bob's Slack)
  const aliceCfg = ws.getPublicConfigForActor({ role: "analyst", email: "alice@example.com" });
  assert.equal(aliceCfg.scope, "personal");
  assert.equal(aliceCfg.discord.configured, true);
  assert.equal(aliceCfg.slack.configured, false);
  assert.equal(aliceCfg.discord.maskedUrl, maskWebhookUrl(aliceDiscord));
  assert.notEqual(aliceCfg.discord.maskedUrl, maskWebhookUrl(adminDiscord));

  // Bob sees only his personal Slack config
  const bobCfg = ws.getPublicConfigForActor({ role: "analyst", email: "bob@example.com" });
  assert.equal(bobCfg.scope, "personal");
  assert.equal(bobCfg.discord.configured, false);
  assert.equal(bobCfg.slack.configured, true);
  assert.equal(bobCfg.slack.maskedUrl, maskWebhookUrl(bobSlack));

  // Alice can test her webhook independently
  const testRes = await ws.sendTestWebhook({
    channel: "discord",
    actorEmail: "alice@example.com",
    scope: "user",
  });
  assert.equal(testRes.ok, true);
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0].url, aliceDiscord);

  // HIGH alert reaches Alice (MEDIUM threshold) and Bob (HIGH threshold), skips Admin (CRITICAL threshold)
  await ws.dispatchAlert({
    id: "alt_multi_user_1",
    title: "High Risk Phishing Campaign",
    description: "Detected credential harvesting kit.",
    severity: "HIGH",
    eventType: "PHISHING_DETECTED",
    source: "PHISHING_DETECTION",
    createdAt: new Date().toISOString(),
  });
  const urlsAfterHigh = deliveries.slice(1).map((d) => d.url);
  assert.deepEqual(urlsAfterHigh.sort(), [aliceDiscord, bobSlack].sort());
});

