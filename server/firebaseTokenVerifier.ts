import crypto from "crypto";
import fs from "fs";
import path from "path";
import axios from "axios";
import type express from "express";

export const ADMIN_EMAIL = "abhirajcsecec@gmail.com";

export type SocRole = "guest" | "analyst" | "admin";

export interface VerifiedActor {
  authenticated: boolean;
  email: string | null;
  uid: string | null;
  role: SocRole;
  isAdmin: boolean;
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
    // Force refresh once in case Google rotated keys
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

export async function resolveVerifiedRequestActor(
  req: express.Request,
  verifier: TokenVerifierFn = verifyFirebaseIdToken
): Promise<VerifiedActor> {
  const authHeader = String(req.headers["authorization"] || "").trim();
  if (!authHeader.startsWith("Bearer ")) {
    return {
      authenticated: false,
      email: null,
      uid: null,
      role: "guest",
      isAdmin: false,
    };
  }
  const rawToken = authHeader.slice(7).trim();
  if (!rawToken) {
    return {
      authenticated: false,
      email: null,
      uid: null,
      role: "guest",
      isAdmin: false,
    };
  }

  const verified = await verifier(rawToken);
  if (!verified || !verified.email) {
    return {
      authenticated: false,
      email: null,
      uid: null,
      role: "guest",
      isAdmin: false,
    };
  }

  const isAdmin = verified.email.toLowerCase() === ADMIN_EMAIL.toLowerCase();
  return {
    authenticated: true,
    email: verified.email,
    uid: verified.uid,
    role: isAdmin ? "admin" : "analyst",
    isAdmin,
    name: verified.name,
  };
}
