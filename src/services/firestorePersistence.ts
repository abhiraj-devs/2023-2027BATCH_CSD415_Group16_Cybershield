import {
  collection,
  deleteDoc,
  doc,
  getDocFromServer,
  getDocs,
  limit,
  query,
  setDoc,
  where,
} from "firebase/firestore";
import { auth, db } from "./firebase";

export enum OperationType {
  CREATE = "create",
  UPDATE = "update",
  DELETE = "delete",
  LIST = "list",
  GET = "get",
  WRITE = "write",
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: Array<{
      providerId?: string | null;
      email?: string | null;
    }>;
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error("Firestore Error: ", JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

function sanitizeDocId(raw: string): string {
  const cleaned = String(raw || "").replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 128);
  return cleaned || `doc_${Date.now()}`;
}

function clip(raw: unknown, maxLen: number): string {
  return String(raw ?? "").slice(0, maxLen);
}

const mirrorDisabledCollections = new Set<string>();

function isPermissionDeniedError(error: unknown): boolean {
  const code = String((error as any)?.code || "").toLowerCase();
  const msg = String(error instanceof Error ? error.message : error || "").toLowerCase();
  return (
    code === "permission-denied" ||
    msg.includes("missing or insufficient permissions") ||
    msg.includes("permission_denied") ||
    msg.includes("permission-denied")
  );
}

function warnMirrorDisabled(collectionName: string): void {
  if (mirrorDisabledCollections.has(collectionName)) return;
  mirrorDisabledCollections.add(collectionName);
  console.warn(
    `Firestore mirror paused for '${collectionName}': publish the updated firestore.rules to your Firebase database to enable client-side cloud sync. Server-side persistence remains active.`
  );
}

let connectionTested = false;
export async function testFirestoreConnection(): Promise<void> {
  if (connectionTested) return;
  connectionTested = true;
  try {
    await getDocFromServer(doc(db, "test", "connection"));
  } catch (error) {
    if (error instanceof Error && error.message.includes("the client is offline")) {
      console.warn("Firestore client appears offline; using server API persistence fallback.");
    }
  }
}

export interface PersistedScanRecordInput {
  id: string;
  kind: "phishing" | "malware" | "email";
  target: string;
  verdict: string;
  riskScore: number;
  summary?: string;
  aiSource?: "GEMINI" | "DETERMINISTIC_FALLBACK" | "LOCAL_ML" | "NONE";
  createdAt?: string;
}

export async function persistScanRecordToFirestore(input: PersistedScanRecordInput): Promise<void> {
  const user = auth.currentUser;
  if (!user || mirrorDisabledCollections.has("scanRecords")) return;
  const scanId = sanitizeDocId(input.id);
  const path = `scanRecords/${scanId}`;
  const payload = {
    scanId,
    ownerId: user.uid,
    userEmail: clip(user.email || "unknown", 256),
    kind: input.kind,
    target: clip(input.target, 512),
    verdict: clip(input.verdict, 48),
    riskScore: Math.min(100, Math.max(0, Number(input.riskScore) || 0)),
    summary: clip(input.summary || "", 2000),
    aiSource: input.aiSource || "NONE",
    createdAt: clip(input.createdAt || new Date().toISOString(), 64),
  };
  try {
    await setDoc(doc(db, "scanRecords", scanId), payload);
  } catch (error) {
    if (isPermissionDeniedError(error)) {
      warnMirrorDisabled("scanRecords");
      return;
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteScanRecordFromFirestore(id: string): Promise<void> {
  const user = auth.currentUser;
  if (!user || mirrorDisabledCollections.has("scanRecords")) return;
  const scanId = sanitizeDocId(id);
  const path = `scanRecords/${scanId}`;
  try {
    await deleteDoc(doc(db, "scanRecords", scanId));
  } catch (error) {
    if (isPermissionDeniedError(error)) {
      warnMirrorDisabled("scanRecords");
      return;
    }
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function fetchUserScanRecordsFromFirestore(maxItems = 50): Promise<PersistedScanRecordInput[]> {
  const user = auth.currentUser;
  if (!user) return [];
  const path = "scanRecords";
  try {
    const q = query(
      collection(db, path),
      where("ownerId", "==", user.uid),
      limit(Math.min(100, Math.max(1, maxItems)))
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: String(data.scanId || d.id),
        kind: data.kind,
        target: String(data.target || ""),
        verdict: String(data.verdict || ""),
        riskScore: Number(data.riskScore || 0),
        summary: String(data.summary || ""),
        aiSource: data.aiSource || "NONE",
        createdAt: String(data.createdAt || ""),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function persistSecurityAlertToFirestore(alert: {
  id: string;
  title: string;
  message: string;
  severity: string;
  source: string;
  status: string;
  aiExplanation?: string;
  createdAt?: string;
  updatedAt?: string;
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || mirrorDisabledCollections.has("securityAlerts")) return;
  const alertId = sanitizeDocId(alert.id);
  const path = `securityAlerts/${alertId}`;
  const validSev = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO"].includes(alert.severity)
    ? alert.severity
    : "INFO";
  const validStatus = ["NEW", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].includes(alert.status)
    ? alert.status
    : "NEW";
  const payload = {
    alertId,
    ownerId: user.uid,
    title: clip(alert.title, 240),
    message: clip(alert.message, 2000),
    severity: validSev,
    source: clip(alert.source, 64),
    status: validStatus,
    ...(alert.aiExplanation ? { aiExplanation: clip(alert.aiExplanation, 2000) } : {}),
    createdAt: clip(alert.createdAt || new Date().toISOString(), 64),
    updatedAt: clip(alert.updatedAt || new Date().toISOString(), 64),
  };
  try {
    await setDoc(doc(db, "securityAlerts", alertId), payload);
  } catch (error) {
    if (isPermissionDeniedError(error)) {
      warnMirrorDisabled("securityAlerts");
      return;
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function persistAuditLogToFirestore(entry: {
  id: string;
  service: string;
  action: string;
  severity?: string;
  targetId?: string;
  summary: string;
  createdAt?: string;
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || mirrorDisabledCollections.has("auditLogs")) return;
  const logId = sanitizeDocId(entry.id);
  const path = `auditLogs/${logId}`;
  const validSev = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(String(entry.severity))
    ? String(entry.severity)
    : "INFO";
  const payload = {
    logId,
    ownerId: user.uid,
    actorEmail: clip(user.email || "unknown", 256),
    service: clip(entry.service, 48),
    action: clip(entry.action, 100),
    severity: validSev,
    ...(entry.targetId ? { targetId: clip(entry.targetId, 128) } : {}),
    summary: clip(entry.summary, 600),
    createdAt: clip(entry.createdAt || new Date().toISOString(), 64),
  };
  try {
    await setDoc(doc(db, "auditLogs", logId), payload);
  } catch (error) {
    if (isPermissionDeniedError(error)) {
      warnMirrorDisabled("auditLogs");
      return;
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function persistIncidentTimelineToFirestore(input: {
  alertId: string;
  assignee?: string;
  status: string;
  severity: string;
  entryCount: number;
  lastEventSummary: string;
  updatedAt?: string;
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || mirrorDisabledCollections.has("incidentTimelines")) return;
  const alertId = sanitizeDocId(input.alertId);
  const path = `incidentTimelines/${alertId}`;
  const payload = {
    alertId,
    ownerId: user.uid,
    actorEmail: clip(user.email || "unknown", 256),
    assignee: clip(input.assignee || "", 256),
    status: clip(input.status, 32),
    severity: clip(input.severity, 16),
    entryCount: Math.max(0, Number(input.entryCount) || 0),
    lastEventSummary: clip(input.lastEventSummary, 600),
    updatedAt: clip(input.updatedAt || new Date().toISOString(), 64),
  };
  try {
    await setDoc(doc(db, "incidentTimelines", alertId), payload, { merge: true });
  } catch (error) {
    if (isPermissionDeniedError(error)) {
      warnMirrorDisabled("incidentTimelines");
      return;
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

