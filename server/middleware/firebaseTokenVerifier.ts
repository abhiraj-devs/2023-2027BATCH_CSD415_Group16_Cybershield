import crypto from "crypto";
import fs from "fs";
import path from "path";
import axios from "axios";
import type express from "express";
import {
  AuthenticatedOrGuestRole,
  PRIMARY_ADMIN_EMAIL,
  RbacRole,
  RbacUserStatus,
  rbacService,
} from "../services/rbacService";
import { auditLogService } from "../services/auditLogService";
import { getRequestId } from "./requestContext";

export const ADMIN_EMAIL = PRIMARY_ADMIN_EMAIL;

export type SocRole = "guest" | "viewer" | "analyst" | "admin";

export interface VerifiedActor {
  authenticated: boolean;
  email: string | null;
  uid: string | null;
  role: SocRole;
  rbacRole: AuthenticatedOrGuestRole;
  status: RbacUserStatus;
  suspended: boolean;
  suspendedReason?: string;
  isAdmin: boolean;
  isReadOnly: boolean;
  name?: string;
}

const GOOGLE_CERTS_URL =
  "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";

let cachedProjectId: string | null = null;
function getFirebaseProjectId(): string {
  if (cachedProjectId) return cachedProjectId;
  const fromEnv = (process.env.FIREBASE_PROJECT_ID || process.env.VITE_FIREBASE_PROJECT_ID || "").trim();
  if (fromEnv) {
    cachedProjectId = fromEnv;
    return fromEnv;
  }
  try {
    const cfgPath = path.resolve(process.cwd(), "src", "services", "fallback-firebase-config.json");
    if (fs.existsSync(cfgPath)) {
      const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
      if (parsed?.projectId && typeof parsed.projectId === "string") {
        cachedProjectId = parsed.projectId.trim();
        return cachedProjectId;
      }
    }
  } catch {
    // Fallback below
  }
  cachedProjectId = "zesty-clover-c3jwj";
  return cachedProjectId;
}

let certCache: { certs: Record<string, string>; expiresAt: number } | null = null;

async function fetchGooglePublicCerts(): Promise<Record<string, string>> {
  const now = Date.now();
  if (certCache && now < certCache.expiresAt) {
    return certCache.certs;
  }
  const resp = await axios.get(GOOGLE_CERTS_URL, {
    timeout: 5000,
    maxRedirects: 0,
  });
  const data = resp.data;
  if (!data || typeof data !== "object") {
    throw new Error("Unable to retrieve Firebase verification certificates.");
  }
  const cacheControl = String(resp.headers["cache-control"] || "");
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlSec = maxAgeMatch ? Math.min(Math.max(Number(maxAgeMatch[1]), 60), 21600) : 3600;
  certCache = {
    certs: data as Record<string, string>,
    expiresAt: now + ttlSec * 1000,
  };
  return certCache.certs;
}

function decodeBase64UrlJson<T = Record<string, any>>(segment: string): T | null {
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const pad = normalized.length % 4;
    const padded = pad ? normalized + "=".repeat(4 - pad) : normalized;
    const raw = Buffer.from(padded, "base64").toString("utf8");
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function verifyFirebaseIdToken(idToken: string): Promise<{
  uid: string;
  email: string;
  name?: string;
} | null> {
  const token = (idToken || "").trim();
  if (!token || token.length > 8192) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [headerSeg, payloadSeg, sigSeg] = parts;
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerSeg);
  const payload = decodeBase64UrlJson<Record<string, any>>(payloadSeg);
  if (!header || !payload) return null;

  if (header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid) {
    return null;
  }

  const projectId = getFirebaseProjectId();
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;
  const nowSec = Math.floor(Date.now() / 1000);

  if (payload.aud !== projectId) return null;
  if (payload.iss !== expectedIssuer) return null;
  if (typeof payload.sub !== "string" || !payload.sub.trim() || payload.sub.length > 128) return null;
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) return null;
  if (typeof payload.iat !== "number" || payload.iat > nowSec + 300) return null;
  if (typeof payload.auth_time !== "number" || payload.auth_time > nowSec + 300) return null;
  if (typeof payload.email !== "string" || !payload.email.includes("@")) return null;

  let certs: Record<string, string>;
  try {
    certs = await fetchGooglePublicCerts();
  } catch {
    return null;
  }

  const cert = certs[header.kid];
  if (!cert) {
    certCache = null;
    try {
      certs = await fetchGooglePublicCerts();
    } catch {
      return null;
    }
  }
  const pem = certs[header.kid];
  if (!pem) return null;

  const signingInput = `${headerSeg}.${payloadSeg}`;
  const sigNorm = sigSeg.replace(/-/g, "+").replace(/_/g, "/");
  const sigPad = sigNorm.length % 4 ? sigNorm + "=".repeat(4 - (sigNorm.length % 4)) : sigNorm;
  const signature = Buffer.from(sigPad, "base64");

  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(signingInput);
  verifier.end();

  if (!verifier.verify(pem, signature)) {
    return null;
  }

  return {
    uid: payload.sub.trim(),
    email: payload.email.toLowerCase().trim(),
    name: typeof payload.name === "string" ? payload.name.trim() : undefined,
  };
}

export type TokenVerifierFn = (token: string) => Promise<{
  uid: string;
  email: string;
  name?: string;
} | null>;

let testOverrideVerifier: TokenVerifierFn | null = null;

export function setTestTokenVerifier(fn: TokenVerifierFn | null): void {
  if (process.env.CYBERSHIELD_ALLOW_TEST_VERIFIER !== "true") {
    throw new Error("Test token verifier cannot be enabled outside automated test runner.");
  }
  testOverrideVerifier = fn;
}

function mapRbacToSocRole(rbacRole: RbacRole): SocRole {
  if (rbacRole === "ADMIN") return "admin";
  if (rbacRole === "SECURITY_VIEWER") return "viewer";
  return "analyst";
}

function buildGuestActor(): VerifiedActor {
  return {
    authenticated: false,
    email: null,
    uid: null,
    role: "guest",
    rbacRole: "GUEST",
    status: "ACTIVE",
    suspended: false,
    isAdmin: false,
    isReadOnly: true,
  };
}

export async function resolveVerifiedRequestActor(
  req: express.Request,
  verifier?: TokenVerifierFn
): Promise<VerifiedActor> {
  const effectiveVerifier: TokenVerifierFn =
    verifier ||
    (process.env.CYBERSHIELD_ALLOW_TEST_VERIFIER === "true" && testOverrideVerifier
      ? testOverrideVerifier
      : verifyFirebaseIdToken);

  const authHeader = String(req.headers["authorization"] || "").trim();
  if (!authHeader.startsWith("Bearer ")) {
    return buildGuestActor();
  }
  const rawToken = authHeader.slice(7).trim();
  if (!rawToken) {
    return buildGuestActor();
  }

  const verified = await effectiveVerifier(rawToken);
  if (!verified || !verified.email) {
    return buildGuestActor();
  }

  const cleanEmail = verified.email.toLowerCase().trim();
  const access = rbacService.resolveAccessForEmail(cleanEmail, verified.uid);
  const role = mapRbacToSocRole(access.role);

  return {
    authenticated: true,
    email: cleanEmail,
    uid: verified.uid,
    role,
    rbacRole: access.role,
    status: access.status,
    suspended: access.suspended,
    suspendedReason: access.reason,
    isAdmin: access.role === "ADMIN" && !access.suspended,
    isReadOnly: access.role === "SECURITY_VIEWER" || access.suspended,
    name: verified.name,
  };
}

export function authorizeActor(
  actor: VerifiedActor,
  allowedRoles: RbacRole[],
  context?: { path?: string; action?: string; requestId?: string }
): { allowed: true } | { allowed: false; statusCode: 401 | 403; code: string; message: string } {
  if (!actor.authenticated || !actor.email || actor.rbacRole === "GUEST") {
    return {
      allowed: false,
      statusCode: 401,
      code: "UNAUTHORIZED",
      message: "Authentication required. Provide a valid Bearer Firebase ID token.",
    };
  }
  if (actor.suspended) {
    auditLogService.record({
      actor: actor.email,
      actorRole: actor.rbacRole,
      service: "AUTH_RBAC",
      action: "RBAC_DENIED",
      severity: "HIGH",
      targetId: context?.path || context?.action,
      requestId: context?.requestId,
      summary: `Blocked suspended user ${actor.email} from ${context?.path || context?.action || "protected resource"}${
        actor.suspendedReason ? ` (${actor.suspendedReason})` : ""
      }`,
    });
    return {
      allowed: false,
      statusCode: 403,
      code: "ACCOUNT_SUSPENDED",
      message: `Access denied: account ${actor.email} is currently suspended.${
        actor.suspendedReason ? ` Reason: ${actor.suspendedReason}` : ""
      }`,
    };
  }
  if (!allowedRoles.includes(actor.rbacRole)) {
    auditLogService.record({
      actor: actor.email,
      actorRole: actor.rbacRole,
      service: "AUTH_RBAC",
      action: "RBAC_DENIED",
      severity: allowedRoles.includes("ADMIN") && allowedRoles.length === 1 ? "HIGH" : "MEDIUM",
      targetId: context?.path || context?.action,
      requestId: context?.requestId,
      summary: `Denied ${actor.rbacRole} (${actor.email}) access to ${context?.path || context?.action || "protected resource"} (requires: ${allowedRoles.join(", ")})`,
    });
    return {
      allowed: false,
      statusCode: 403,
      code: "FORBIDDEN",
      message: `Access denied for role ${actor.rbacRole}. Required role: ${allowedRoles.join(" or ")}.`,
    };
  }
  return { allowed: true };
}

export function requireRoles(allowedRoles: RbacRole[]) {
  return async (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const requestId = getRequestId(req);
    const actor = await resolveVerifiedRequestActor(req);
    const check = authorizeActor(actor, allowedRoles, {
      path: req.originalUrl || req.path,
      requestId,
    });
    if (!check.allowed) {
      return res.status(check.statusCode).json({
        success: false,
        requestId,
        error: { code: check.code, message: check.message },
      });
    }
    (req as express.Request & { verifiedActor?: VerifiedActor }).verifiedActor = actor;
    return next();
  };
}

export function rejectSuspendedActor(
  req: express.Request,
  res: express.Response,
  actor: VerifiedActor
): boolean {
  if (!actor.authenticated || !actor.suspended || !actor.email) return false;
  const requestId = getRequestId(req);
  auditLogService.record({
    actor: actor.email,
    actorRole: actor.rbacRole,
    service: "AUTH_RBAC",
    action: "RBAC_DENIED",
    severity: "HIGH",
    targetId: req.originalUrl || req.path,
    requestId,
    summary: `Blocked suspended user ${actor.email} from ${req.originalUrl || req.path}${
      actor.suspendedReason ? ` (${actor.suspendedReason})` : ""
    }`,
  });
  res.status(403).json({
    success: false,
    requestId,
    error: {
      code: "ACCOUNT_SUSPENDED",
      message: `Access denied: account ${actor.email} is currently suspended.${
        actor.suspendedReason ? ` Reason: ${actor.suspendedReason}` : ""
      }`,
    },
  });
  return true;
}

export const requireAuthenticated = requireRoles(["ADMIN", "SOC_ANALYST", "SECURITY_VIEWER"]);
export const requireAnalystOrAdmin = requireRoles(["ADMIN", "SOC_ANALYST"]);
export const requireAdmin = requireRoles(["ADMIN"]);
