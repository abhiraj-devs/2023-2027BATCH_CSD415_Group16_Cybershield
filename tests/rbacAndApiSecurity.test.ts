import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";

let app: any;
let alertManager: any;
let rbacService: any;
let setTestTokenVerifier: ((fn: any) => void) | null = null;

const PRIMARY_ADMIN = "abhirajcsecec@gmail.com";
const TEST_ANALYST = "soc.analyst.rbac.test@cybershield.local";
const TEST_VIEWER = "sec.viewer.rbac.test@cybershield.local";
const TEST_ADMIN_2 = "secondary.admin.test@cybershield.local";

const TOKENS: Record<string, { uid: string; email: string; name: string }> = {
  "tok-admin": { uid: "uid_admin_primary", email: PRIMARY_ADMIN, name: "Primary Admin" },
  "tok-admin-2": { uid: "uid_admin_2", email: TEST_ADMIN_2, name: "Secondary Admin" },
  "tok-analyst": { uid: "uid_analyst_1", email: TEST_ANALYST, name: "SOC Analyst" },
  "tok-viewer": { uid: "uid_viewer_1", email: TEST_VIEWER, name: "Security Viewer" },
};

let server: Server;
let baseUrl = "";
let seededAlertId = "";
let usersBackup: string | null = null;
let fpBackup: string | null = null;
let auditBackup: string | null = null;

const DATA_DIR = path.resolve(process.cwd(), "data");
const USERS_FILE = path.join(DATA_DIR, "users_roles.json");
const FP_FILE = path.join(DATA_DIR, "false_positives.json");
const AUDIT_FILE = path.join(DATA_DIR, "audit_logs.json");

function snapFile(p: string): string | null {
  return fs.existsSync(p) ? fs.readFileSync(p, "utf8") : null;
}

function restoreFile(p: string, content: string | null): void {
  if (content === null) {
    if (fs.existsSync(p)) fs.unlinkSync(p);
  } else {
    fs.writeFileSync(p, content, "utf8");
  }
}

async function api(
  route: string,
  opts: {
    method?: string;
    token?: string | null;
    headers?: Record<string, string>;
    body?: any;
    rawBody?: string;
  } = {}
) {
  const headers: Record<string, string> = {
    ...(opts.headers || {}),
  };
  if (opts.token) {
    headers["Authorization"] = `Bearer ${opts.token}`;
  }
  if (opts.body !== undefined || opts.rawBody !== undefined) {
    headers["Content-Type"] = headers["Content-Type"] || "application/json";
  }

  const res = await fetch(`${baseUrl}${route}`, {
    method: opts.method || "GET",
    headers,
    body: opts.rawBody !== undefined ? opts.rawBody : opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, body: json };
}

before(async () => {
  process.env.CYBERSHIELD_NO_AUTO_LISTEN = "true";
  process.env.CYBERSHIELD_ALLOW_TEST_VERIFIER = "true";

  const srvMod = await import("../server");
  const verMod = await import("../server/middleware/firebaseTokenVerifier");
  app = srvMod.app;
  alertManager = srvMod.alertManager;
  rbacService = srvMod.rbacService;
  setTestTokenVerifier = verMod.setTestTokenVerifier;

  usersBackup = snapFile(USERS_FILE);
  fpBackup = snapFile(FP_FILE);
  auditBackup = snapFile(AUDIT_FILE);

  setTestTokenVerifier(async (token: string) => TOKENS[token] || null);

  rbacService.upsertManagedUser({
    email: TEST_ADMIN_2,
    uid: "uid_admin_2",
    displayName: "Secondary Admin",
    role: "ADMIN",
    actorEmail: PRIMARY_ADMIN,
    actorUid: "uid_admin_primary",
  });
  rbacService.upsertManagedUser({
    email: TEST_ANALYST,
    uid: "uid_analyst_1",
    displayName: "SOC Analyst",
    role: "SOC_ANALYST",
    actorEmail: PRIMARY_ADMIN,
    actorUid: "uid_admin_primary",
  });
  rbacService.upsertManagedUser({
    email: TEST_VIEWER,
    uid: "uid_viewer_1",
    displayName: "Security Viewer",
    role: "SECURITY_VIEWER",
    actorEmail: PRIMARY_ADMIN,
    actorUid: "uid_admin_primary",
  });

  const seeded = alertManager.ingestAlert(
    {
      eventType: "PHISHING_DETECTED",
      severity: "HIGH",
      title: "Test RBAC Phishing Alert",
      message: "Seeded integration alert for role testing.",
      source: "PHISHING_DETECTION",
      metadata: { indicator: "http://evil-rbac-test.xyz/login" },
    },
    { dispatchWebhook: false }
  );
  seededAlertId = seeded.alert.id;

  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  setTestTokenVerifier?.(null);
  if (server) {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  restoreFile(USERS_FILE, usersBackup);
  restoreFile(FP_FILE, fpBackup);
  restoreFile(AUDIT_FILE, auditBackup);
});

test("Strict ADMIN-only ML Performance endpoints return 200 for ADMIN and 401/403 for all non-admins", async () => {
  const adminEndpoints = [
    { method: "GET", path: "/api/admin/ml/dashboard" },
    { method: "POST", path: "/api/admin/ml/evaluate" },
    { method: "GET", path: "/api/admin/ml/consistency" },
    { method: "GET", path: "/api/admin/ml/drift" },
    { method: "GET", path: "/api/ml/performance" },
    { method: "POST", path: "/api/ml/reevaluate" },
    { method: "GET", path: "/api/ml/export?format=json" },
  ];

  for (const ep of adminEndpoints) {
    const guestRes = await api(ep.path, {
      method: ep.method,
      headers: { "x-user-email": PRIMARY_ADMIN },
    });
    assert.equal(guestRes.status, 401, `Guest (even with spoofed email) must get 401 on ${ep.path}`);

    const viewerRes = await api(ep.path, { method: ep.method, token: "tok-viewer" });
    assert.equal(viewerRes.status, 403, `SECURITY_VIEWER must get 403 on ${ep.path}`);

    const analystRes = await api(ep.path, { method: ep.method, token: "tok-analyst" });
    assert.equal(analystRes.status, 403, `SOC_ANALYST must get 403 on ${ep.path}`);

    const adminRes = await api(ep.path, { method: ep.method, token: "tok-admin" });
    assert.equal(adminRes.status, 200, `ADMIN must get 200 on ${ep.path}`);
    if (ep.path.includes("/api/ml/export")) {
      assert.ok(adminRes.body?.evaluationId || adminRes.body?.metrics, "Export JSON should return evaluation report");
    } else {
      assert.equal(adminRes.body.success, true);
    }
  }

  // Export format validation + re-evaluate 30s cooldown protection
  const badExport = await api("/api/ml/export?format=xml", { method: "GET", token: "tok-admin" });
  assert.equal(badExport.status, 400);

  const cooldownRes = await api("/api/ml/reevaluate", { method: "POST", token: "tok-admin" });
  assert.equal(cooldownRes.status, 429);
});

test("Public service & phishing status endpoints never expose internal ML metrics or training datasets", async () => {
  const engineRes = await api("/api/phishing/engine-status");
  assert.equal(engineRes.status, 200);
  const engineJsonStr = JSON.stringify(engineRes.body);
  assert.ok(!engineJsonStr.includes("trainingSamples"));
  assert.ok(!engineJsonStr.includes("oobAccuracy"));
  assert.ok(!engineJsonStr.includes("featureImportances"));
  assert.ok(!engineJsonStr.includes("evaluationCorpus"));

  const servicesRes = await api("/api/services/status");
  assert.equal(servicesRes.status, 200);
  const svcStr = JSON.stringify(servicesRes.body.data?.services?.localMl || {});
  assert.ok(!svcStr.includes("trainingSamples"));
  assert.ok(!svcStr.includes("oobAccuracy"));
});

test("RBAC enforces role matrix across Admin Control, False Positives, Alerts, Malware Upload, and Read-Only Viewer", async () => {
  // Admin Control routes
  assert.equal((await api("/api/admin/users", { token: "tok-analyst" })).status, 403);
  assert.equal((await api("/api/admin/users", { token: "tok-viewer" })).status, 403);
  assert.equal((await api("/api/admin/users", { token: "tok-admin" })).status, 200);

  assert.equal((await api("/api/admin/system-health", { token: "tok-analyst" })).status, 403);
  const healthRes = await api("/api/admin/system-health", { token: "tok-admin" });
  assert.equal(healthRes.status, 200);
  assert.equal(healthRes.body.data.services.length, 12);

  // SECURITY_VIEWER is blocked from active scan mutations and analyst workflows (HTTP 403)
  assert.equal(
    (await api("/api/phishing/analyze", { method: "POST", token: "tok-viewer", body: { url: "https://example.com" } })).status,
    403
  );
  assert.equal(
    (await api("/api/quick-scan", { method: "POST", token: "tok-viewer", body: { query: "https://example.com" } })).status,
    403
  );
  assert.equal(
    (await api("/api/email/analyze", { method: "POST", token: "tok-viewer", body: { rawEmail: "Subject: test\n\nhello world" } })).status,
    403
  );
  assert.equal(
    (
      await api("/api/malware/upload", {
        method: "POST",
        token: "tok-viewer",
        body: { fileName: "sample.txt", fileBase64: Buffer.from("hello").toString("base64") },
      })
    ).status,
    403
  );
  assert.equal(
    (await api("/api/phishing/false-positives", { token: "tok-viewer" })).status,
    403
  );
  assert.equal(
    (await api(`/api/alerts/${seededAlertId}/assign`, { method: "PATCH", token: "tok-viewer", body: { assignee: TEST_ANALYST } })).status,
    403
  );

  // SECURITY_VIEWER CAN read authorized timeline & alerts
  assert.equal((await api(`/api/alerts/${seededAlertId}/timeline`, { token: "tok-viewer" })).status, 200);
  assert.equal((await api(`/api/alerts/${seededAlertId}/timeline`, { token: null })).status, 401);

  // SOC_ANALYST CAN assign, attach evidence, submit false positives, but CANNOT delete alerts or adjust network thresholds
  assert.equal(
    (await api(`/api/alerts/${seededAlertId}/assign`, { method: "PATCH", token: "tok-analyst", body: { assignee: TEST_ANALYST } })).status,
    200
  );
  assert.equal(
    (
      await api(`/api/alerts/${seededAlertId}/evidence`, {
        method: "POST",
        token: "tok-analyst",
        body: { type: "URL", value: "http://evil-rbac-test.xyz/login", note: "Captured link" },
      })
    ).status,
    201
  );
  assert.equal((await api(`/api/alerts/${seededAlertId}`, { method: "DELETE", token: "tok-analyst" })).status, 403);
  assert.equal(
    (await api("/api/network/thresholds", { method: "PATCH", token: "tok-analyst", body: { egressCapMbps: 95 } })).status,
    403
  );
  assert.equal((await api(`/api/alerts/${seededAlertId}`, { method: "DELETE", token: "tok-admin" })).status, 200);
});

test("Privilege escalation prevention blocks self-role changes and primary admin demotion", async () => {
  // Self role change blocked (ADMIN trying to update their own uid)
  const selfRes = await api("/api/admin/users/uid_admin_2/role", {
    method: "PATCH",
    token: "tok-admin-2",
    body: { role: "SECURITY_VIEWER" },
  });
  assert.equal(selfRes.status, 403);
  assert.equal(selfRes.body.error.code, "SELF_ROLE_CHANGE_FORBIDDEN");

  // Demoting immutable primary admin blocked
  const demotePrimaryRes = await api(`/api/admin/users/${encodeURIComponent(PRIMARY_ADMIN)}/role`, {
    method: "PATCH",
    token: "tok-admin-2",
    body: { role: "SOC_ANALYST" },
  });
  assert.equal(demotePrimaryRes.status, 403);
  assert.equal(demotePrimaryRes.body.error.code, "PRIMARY_ADMIN_IMMUTABLE");
});

test("Security controls reject SSRF webhooks, bad URL schemes, traversal backup IDs, malformed JSON, and rate bursts", async () => {
  // Correlation ID header present
  const health = await api("/api/health");
  assert.equal(health.status, 200);
  assert.ok(health.headers.get("x-request-id"), "X-Request-Id header must be present");

  // SSRF webhook rejection
  const ssrfRes = await api("/api/alerts/integrations", {
    method: "PATCH",
    token: "tok-analyst",
    body: { discordWebhookUrl: "http://169.254.169.254/latest/meta-data" },
  });
  assert.equal(ssrfRes.status, 400);

  // Bad URL scheme / control chars on phishing scan
  const badScheme = await api("/api/phishing/analyze", {
    method: "POST",
    token: "tok-analyst",
    body: { url: "javascript:alert(1)" },
  });
  assert.equal(badScheme.status, 400);

  // Path traversal blocked on backup verification
  const traversalRes = await api("/api/admin/backups/..%2f..%2fetc/verify", {
    method: "POST",
    token: "tok-admin",
  });
  assert.equal(traversalRes.status, 400);

  // Malformed JSON handling returns clean 400 JSON without leaking stack trace
  const badJson = await api("/api/phishing/analyze", {
    method: "POST",
    token: "tok-analyst",
    rawBody: "{ invalid-json:",
  });
  assert.equal(badJson.status, 400);
  assert.equal(badJson.body.success, false);
  assert.ok(!JSON.stringify(badJson.body).includes("at JSON.parse"));

  // Rate-limiting test on /api/network/speedtest/record (cap = 20/min per IP)
  let hit429 = false;
  for (let i = 0; i < 25; i++) {
    const r = await api("/api/network/speedtest/record", {
      method: "POST",
      body: { downloadMbps: 10, uploadMbps: 5, latencyMs: 12 },
    });
    if (r.status === 429) {
      hit429 = true;
      break;
    }
  }
  assert.equal(hit429, true, "Rate limiter must enforce HTTP 429 on request bursts");
});
