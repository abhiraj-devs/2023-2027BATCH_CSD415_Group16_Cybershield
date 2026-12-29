import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AlertManager } from "../server/services/alertService";
import { WebhookService } from "../server/services/webhookService";
import { SystemHealthService } from "../server/services/systemHealthService";
import { BackupService } from "../server/services/backupService";
import { NetworkTelemetryService, isValidIp } from "../server/services/telemetryService";

test("AlertManager records chronological SOC Investigation Timeline across assign, reassign, evidence, note, severity, and resolve", () => {
  const ws = new WebhookService({ httpPost: async () => ({ status: 204 }) });
  const mgr = new AlertManager({ webhookService: ws });

  const { alert } = mgr.ingestAlert(
    {
      eventType: "MALWARE_DETECTED",
      severity: "HIGH",
      title: "Suspicious Loader Binary Detected",
      message: "Endpoint WIN-CORP01 flagged unknown loader.",
      source: "MALWARE_FORENSICS",
    },
    { dispatchWebhook: false }
  );

  // Assign & reassign
  mgr.assignAlert(alert.id, {
    assignee: "alice.analyst@example.com",
    actorEmail: "admin@example.com",
    actorRole: "ADMIN",
  });
  mgr.assignAlert(alert.id, {
    assignee: "bob.analyst@example.com",
    actorEmail: "alice.analyst@example.com",
    actorRole: "SOC_ANALYST",
  });

  // Start investigation, adjust severity, add evidence, note, AI brief, resolve
  mgr.transitionAlert(alert.id, {
    status: "INVESTIGATING",
    severity: "CRITICAL",
    note: "Isolated workstation and pulled memory artifacts.",
    actorEmail: "bob.analyst@example.com",
    actorRole: "SOC_ANALYST",
  });
  mgr.addEvidence(alert.id, {
    type: "HASH",
    value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    note: "Dropper SHA-256",
    actorEmail: "bob.analyst@example.com",
    actorRole: "SOC_ANALYST",
  });
  mgr.recordAiExplanation(alert.id, {
    actorEmail: "bob.analyst@example.com",
    actorRole: "SOC_ANALYST",
    source: "DETERMINISTIC_FALLBACK",
    model: "fallback",
  });
  mgr.transitionAlert(alert.id, {
    status: "RESOLVED",
    resolutionReason: "Host re-imaged and hash blocked.",
    actorEmail: "bob.analyst@example.com",
    actorRole: "SOC_ANALYST",
  });

  const timeline = mgr.getTimeline(alert.id);
  const eventTypes = timeline.map((t) => t.type);
  assert.deepEqual(eventTypes, [
    "INCIDENT_CREATED",
    "ALERT_GENERATED",
    "ANALYST_ASSIGNED",
    "ANALYST_ASSIGNED",
    "SEVERITY_CHANGED",
    "INVESTIGATION_STARTED",
    "STATUS_CHANGED",
    "NOTE_ADDED",
    "EVIDENCE_ADDED",
    "AI_EXPLAINED",
    "INCIDENT_RESOLVED",
  ]);
  assert.equal(alert.assignee, "bob.analyst@example.com");
  assert.equal(alert.evidenceRefs.length, 1);
  assert.equal(alert.resolutionReason, "Host re-imaged and hash blocked.");

  // Guest query redacts hostnames, notes, evidence, and assignee email
  const guestView = mgr.queryAlerts({ role: "guest" }).alerts[0];
  assert.ok(!guestView.message.includes("WIN-CORP01"));
  assert.equal(guestView.notes.length, 0);
  assert.equal(guestView.evidenceRefs.length, 0);
  assert.equal(guestView.assignee, "Assigned SOC Operator");
});

test("NetworkTelemetryService validates IPs and flags watched ports and bandwidth egress anomalies", () => {
  assert.equal(isValidIp("192.168.1.50"), true);
  assert.equal(isValidIp("999.1.1.1"), false);
  assert.equal(isValidIp("not-an-ip"), false);

  const svc = new NetworkTelemetryService({
    getThreatIntel: () => [
      { indicatorType: "IP", indicator: "203.0.113.99", threatName: "C2 Beacon", severity: "CRITICAL" },
    ],
    pushAlert: () => {},
    dispatchWebhook: async () => "disabled",
    syncLegacyEvents: () => {},
  });

  const res = svc.ingestAgentPayload({
    endpointId: "ep_test_1",
    hostname: "SOC-SENSOR-01",
    rxMbps: 1.2,
    txMbps: 120.5,
    pps: 950,
    connections: [
      {
        remoteIp: "203.0.113.99",
        remotePort: 4444,
        protocol: "TCP",
        state: "ESTABLISHED",
        processName: "curl",
      },
    ],
  });

  assert.equal(res.acceptedConnections, 1);
  assert.ok(res.anomaliesTriggered >= 1);
  const snap = svc.getSnapshot({ window: "15m", endpointId: "ep_test_1" });
  assert.ok(snap.anomalies.length >= 1, "IOC + watched port + egress spike should trigger anomaly");
  assert.equal(snap.recentTraffic[0].isIocMatch, true);
});

test("SystemHealthService correlation middleware and 5xx error ring buffer work end to end", async () => {
  const healthSvc = new SystemHealthService();
  const mw = healthSvc.createRequestCorrelationMiddleware();

  let setHeaderKey = "";
  let setHeaderVal = "";
  const req: any = { headers: {}, method: "GET", path: "/api/test-fail", originalUrl: "/api/test-fail" };
  let finishCb: (() => void) | null = null;
  const res: any = {
    statusCode: 502,
    setHeader: (k: string, v: string) => {
      setHeaderKey = k;
      setHeaderVal = v;
    },
    on: (evt: string, cb: () => void) => {
      if (evt === "finish") finishCb = cb;
    },
  };

  mw(req, res, () => {});
  assert.equal(setHeaderKey, "X-Request-Id");
  assert.ok(setHeaderVal.startsWith("req_"));
  finishCb?.();

  const snapshot = await healthSvc.getHealthSnapshot({
    aiStatus: { configured: false, status: "UNCONFIGURED" },
    malwareStatus: { vtConfigured: false, cooldownActive: false, malwareBazaarConfigured: false },
    pipelineStatus: { enabled: true, feeds: [{ id: "CISA", status: "HEALTHY", mode: "LIVE" }] },
    telemetryStatus: { mode: "PASSIVE_SENSOR", totalEvents: 3 },
    phishGuardUrl: "http://127.0.0.1:1/unreachable",
    emailRenderUrl: "http://127.0.0.1:1/unreachable",
    forceRefresh: true,
  });

  assert.equal(snapshot.services.length, 12);
  assert.equal(snapshot.recentErrorsCount, 1);
  assert.equal(snapshot.recentErrors[0].requestId, setHeaderVal);
});

test("BackupService creates SHA-256 verified snapshots and detects file tampering or deletion", () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "cs-bkp-"));
  try {
    fs.writeFileSync(path.join(tmpData, "users_roles.json"), JSON.stringify([{ email: "admin@example.com", role: "ADMIN" }]));
    fs.writeFileSync(path.join(tmpData, "audit_logs.json"), JSON.stringify([{ action: "INIT" }]));

    const bkp = new BackupService(tmpData);
    const manifest = bkp.createBackup("admin@example.com");
    assert.equal(manifest.fileCount, 2);
    assert.equal(bkp.listBackups().length, 1);

    const okVerify = bkp.verifyBackup(manifest.backupId);
    assert.equal(okVerify.valid, true);
    assert.equal(okVerify.manifestIntegrityOk, true);
    assert.deepEqual(okVerify.mismatchedFiles, []);

    // Tamper with backed-up file and confirm integrity failure
    const tamperedFile = path.join(tmpData, "backups", manifest.backupId, "users_roles.json");
    fs.writeFileSync(tamperedFile, JSON.stringify([{ email: "evil@example.com", role: "ADMIN" }]));
    const badVerify = bkp.verifyBackup(manifest.backupId);
    assert.equal(badVerify.valid, false);
    assert.deepEqual(badVerify.mismatchedFiles, ["users_roles.json"]);

    // Reject traversal backup IDs
    assert.throws(() => bkp.verifyBackup("../secret"), (err: any) => err.statusCode === 400);
  } finally {
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});
