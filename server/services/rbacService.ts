import fs from "fs";
import path from "path";
import { auditLogService } from "./auditLogService";

export const PRIMARY_ADMIN_EMAIL = "abhirajcsecec@gmail.com";

export type RbacRole = "ADMIN" | "SOC_ANALYST" | "SECURITY_VIEWER";
export type AuthenticatedOrGuestRole = RbacRole | "GUEST";
export type RbacUserStatus = "ACTIVE" | "SUSPENDED";

export interface ManagedUserRecord {
  uid: string | null;
  email: string;
  displayName: string;
  role: RbacRole;
  status: RbacUserStatus;
  preAssigned?: boolean;
  reason?: string;
  assignedBy: string;
  assignedAt: string;
  updatedBy: string;
  updatedAt: string;
  lastLoginAt: string;
  lastSeenAt: string;
  isPrimaryAdmin?: boolean;
  immutableAdmin?: boolean;
}

const VALID_ROLES = new Set<RbacRole>(["ADMIN", "SOC_ANALYST", "SECURITY_VIEWER"]);
const EMAIL_FORMAT_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DEFAULT_USERS_PATH = path.resolve(process.cwd(), "data", "users_roles.json");

export function normalizeRbacRole(raw: unknown): RbacRole | null {
  const upper = String(raw || "").trim().toUpperCase();
  if (upper === "ADMIN") return "ADMIN";
  if (upper === "SOC_ANALYST" || upper === "ANALYST") return "SOC_ANALYST";
  if (upper === "SECURITY_VIEWER" || upper === "VIEWER" || upper === "USER") return "SECURITY_VIEWER";
  return null;
}

export function normalizeRbacStatus(raw: unknown): RbacUserStatus | null {
  const upper = String(raw || "").trim().toUpperCase();
  if (upper === "ACTIVE") return "ACTIVE";
  if (upper === "SUSPENDED") return "SUSPENDED";
  return null;
}

export class RbacService {
  private users: ManagedUserRecord[] = [];
  private readonly filePath: string;
  private readonly persistOnWrite: boolean;

  constructor(filePath = DEFAULT_USERS_PATH, persistOnWrite = true) {
    this.filePath = filePath;
    this.persistOnWrite = persistOnWrite;
    this.loadFromDisk();
    this.ensurePrimaryAdminSeed();
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(this.filePath)) return;
      const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      if (Array.isArray(parsed)) {
        this.users = parsed
          .filter((u) => u && typeof u.email === "string")
          .map((u) => {
            const cleanEmail = String(u.email).toLowerCase().trim().slice(0, 256);
            const isPrimary = cleanEmail === PRIMARY_ADMIN_EMAIL.toLowerCase();
            const now = new Date().toISOString();
            const assignedAt = typeof u.assignedAt === "string" ? u.assignedAt : now;
            const lastLoginAt = typeof u.lastLoginAt === "string" ? u.lastLoginAt : assignedAt;
            return {
              uid: typeof u.uid === "string" && u.uid.trim() ? u.uid.trim().slice(0, 128) : null,
              email: cleanEmail,
              displayName: String(u.displayName || cleanEmail.split("@")[0] || "User").slice(0, 120),
              role: isPrimary ? "ADMIN" : normalizeRbacRole(u.role) || "SOC_ANALYST",
              status: isPrimary ? "ACTIVE" : normalizeRbacStatus(u.status) || "ACTIVE",
              preAssigned: Boolean(u.preAssigned || !u.uid),
              reason: typeof u.reason === "string" ? u.reason.slice(0, 240) : undefined,
              assignedBy: String(u.assignedBy || "system").slice(0, 200),
              assignedAt,
              updatedBy: String(u.updatedBy || u.assignedBy || "system").slice(0, 200),
              updatedAt: typeof u.updatedAt === "string" ? u.updatedAt : assignedAt,
              lastLoginAt,
              lastSeenAt: typeof u.lastSeenAt === "string" ? u.lastSeenAt : lastLoginAt,
              isPrimaryAdmin: isPrimary || Boolean(u.isPrimaryAdmin || u.immutableAdmin),
              immutableAdmin: isPrimary || Boolean(u.immutableAdmin),
            };
          });
      }
    } catch {
      this.users = [];
    }
  }

  public reloadFromDisk(): void {
    this.users = [];
    this.loadFromDisk();
    this.ensurePrimaryAdminSeed();
  }

  private ensurePrimaryAdminSeed(): void {
    const now = new Date().toISOString();
    const existing = this.users.find((u) => u.email === PRIMARY_ADMIN_EMAIL.toLowerCase());
    if (!existing) {
      this.users.unshift({
        uid: "admin_primary",
        email: PRIMARY_ADMIN_EMAIL.toLowerCase(),
        displayName: "Primary SOC Admin",
        role: "ADMIN",
        status: "ACTIVE",
        preAssigned: false,
        assignedBy: "system_bootstrap",
        assignedAt: now,
        updatedBy: "system_bootstrap",
        updatedAt: now,
        lastLoginAt: now,
        lastSeenAt: now,
        isPrimaryAdmin: true,
        immutableAdmin: true,
      });
      this.flushSync();
    } else {
      existing.role = "ADMIN";
      existing.status = "ACTIVE";
      existing.isPrimaryAdmin = true;
      existing.immutableAdmin = true;
    }
  }

  public flushSync(): void {
    if (!this.persistOnWrite) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.filePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.users, null, 2), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Non-fatal persistence safeguard
    }
  }

  public getUserByIdentifier(identifier: string): ManagedUserRecord | null {
    const clean = String(identifier || "").trim().toLowerCase();
    if (!clean) return null;
    const found = this.users.find(
      (u) => u.email.toLowerCase() === clean || (u.uid && u.uid.toLowerCase() === clean)
    );
    return found ? { ...found } : null;
  }

  public resolveAccessForEmail(
    email: string,
    uid?: string | null
  ): {
    role: RbacRole;
    status: RbacUserStatus;
    suspended: boolean;
    reason?: string;
    record: ManagedUserRecord | null;
  } {
    const cleanEmail = email.toLowerCase().trim();
    if (cleanEmail === PRIMARY_ADMIN_EMAIL.toLowerCase()) {
      const primary = this.users.find((u) => u.email === cleanEmail) || null;
      return {
        role: "ADMIN",
        status: "ACTIVE",
        suspended: false,
        record: primary ? { ...primary } : null,
      };
    }
    const found = this.users.find(
      (u) => u.email === cleanEmail || (uid && u.uid === uid)
    );
    if (!found) {
      return {
        role: "SOC_ANALYST",
        status: "ACTIVE",
        suspended: false,
        record: null,
      };
    }
    return {
      role: found.role,
      status: found.status || "ACTIVE",
      suspended: found.status === "SUSPENDED",
      reason: found.reason,
      record: { ...found },
    };
  }

  public resolveRoleForEmail(email: string, uid?: string | null): RbacRole {
    return this.resolveAccessForEmail(email, uid).role;
  }

  public recordAuthenticatedSession(input: {
    uid: string;
    email: string;
    name?: string;
    explicitLogin?: boolean;
    requestId?: string;
  }): ManagedUserRecord {
    const cleanEmail = input.email.toLowerCase().trim();
    const cleanUid = input.uid.trim();
    const now = new Date().toISOString();
    const isPrimaryAdmin = cleanEmail === PRIMARY_ADMIN_EMAIL.toLowerCase();

    let record = this.users.find(
      (u) => u.email === cleanEmail || (u.uid && u.uid === cleanUid)
    );
    if (!record) {
      record = {
        uid: cleanUid,
        email: cleanEmail,
        displayName: (input.name || cleanEmail.split("@")[0] || "Operator").slice(0, 120),
        role: isPrimaryAdmin ? "ADMIN" : "SOC_ANALYST",
        status: "ACTIVE",
        preAssigned: false,
        assignedBy: isPrimaryAdmin ? "system_bootstrap" : "default_onboarding",
        assignedAt: now,
        updatedBy: isPrimaryAdmin ? "system_bootstrap" : "default_onboarding",
        updatedAt: now,
        lastLoginAt: now,
        lastSeenAt: now,
        isPrimaryAdmin,
        immutableAdmin: isPrimaryAdmin,
      };
      this.users.push(record);
      this.flushSync();
      auditLogService.record({
        actor: cleanEmail,
        actorRole: record.role,
        service: "AUTH_RBAC",
        action: "USER_PROVISIONED",
        severity: "INFO",
        targetId: cleanUid,
        requestId: input.requestId,
        summary: `Provisioned authenticated session for ${cleanEmail} with role ${record.role}`,
      });
    } else {
      const wasPreAssigned = record.preAssigned || record.uid === null;
      if ((record.uid === "admin_primary" || !record.uid) && cleanUid) {
        record.uid = cleanUid;
      }
      if (wasPreAssigned && record.uid) {
        record.preAssigned = false;
      }
      if (input.name && input.name.trim()) {
        record.displayName = input.name.trim().slice(0, 120);
      }
      if (isPrimaryAdmin) {
        record.role = "ADMIN";
        record.status = "ACTIVE";
        record.isPrimaryAdmin = true;
        record.immutableAdmin = true;
      }
      record.lastLoginAt = now;
      record.lastSeenAt = now;
      this.flushSync();

      if (wasPreAssigned) {
        auditLogService.record({
          actor: cleanEmail,
          actorRole: record.role,
          service: "AUTH_RBAC",
          action: "PREASSIGNED_USER_BOUND",
          severity: "INFO",
          targetId: cleanUid,
          requestId: input.requestId,
          summary: `Bound pre-assigned RBAC user ${cleanEmail} (${record.role}, ${record.status}) to Firebase UID`,
        });
      } else if (input.explicitLogin) {
        auditLogService.record({
          actor: cleanEmail,
          actorRole: record.role,
          service: "AUTH_RBAC",
          action: "USER_SESSION_VERIFIED",
          severity: "INFO",
          targetId: record.uid || cleanEmail,
          requestId: input.requestId,
          summary: `Verified Firebase session for ${cleanEmail} (${record.role})`,
        });
      }
    }

    return { ...record };
  }

  public listUsers(filters?: { search?: string; role?: string; status?: string }): ManagedUserRecord[] {
    const q = filters?.search?.trim().toLowerCase();
    const roleFilter = normalizeRbacRole(filters?.role);
    const statusFilter = normalizeRbacStatus(filters?.status);

    return this.users
      .filter((u) => {
        if (roleFilter && u.role !== roleFilter) return false;
        if (statusFilter && u.status !== statusFilter) return false;
        if (q) {
          const hay = `${u.email} ${u.displayName} ${u.uid || "pending"} ${u.role} ${u.status}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .map((u) => ({ ...u }))
      .sort((a, b) => {
        const rank: Record<RbacRole, number> = { ADMIN: 0, SOC_ANALYST: 1, SECURITY_VIEWER: 2 };
        const diff = rank[a.role] - rank[b.role];
        return diff !== 0 ? diff : a.email.localeCompare(b.email);
      });
  }

  public getCounts() {
    return {
      total: this.users.length,
      active: this.users.filter((u) => u.status === "ACTIVE").length,
      suspended: this.users.filter((u) => u.status === "SUSPENDED").length,
      preAssigned: this.users.filter((u) => u.preAssigned || u.uid === null).length,
      byRole: {
        ADMIN: this.users.filter((u) => u.role === "ADMIN" && u.status === "ACTIVE").length,
        SOC_ANALYST: this.users.filter((u) => u.role === "SOC_ANALYST" && u.status === "ACTIVE").length,
        SECURITY_VIEWER: this.users.filter((u) => u.role === "SECURITY_VIEWER" && u.status === "ACTIVE").length,
      },
    };
  }

  public preAssignUser(input: {
    email: string;
    displayName?: string;
    role: unknown;
    reason?: string;
    actorEmail: string;
    requestId?: string;
  }): ManagedUserRecord {
    const cleanEmail = String(input.email || "").toLowerCase().trim();
    if (!cleanEmail || !EMAIL_FORMAT_RE.test(cleanEmail) || cleanEmail.length > 256) {
      throw Object.assign(new Error("A valid email address is required."), {
        statusCode: 400,
        code: "INVALID_EMAIL",
      });
    }
    const normalizedRole = normalizeRbacRole(input.role);
    if (!normalizedRole || !VALID_ROLES.has(normalizedRole)) {
      throw Object.assign(new Error("Role must be ADMIN, SOC_ANALYST, or SECURITY_VIEWER."), {
        statusCode: 400,
        code: "INVALID_ROLE",
      });
    }
    const existing = this.users.find((u) => u.email.toLowerCase() === cleanEmail);
    if (existing) {
      throw Object.assign(new Error(`User ${cleanEmail} already exists in RBAC directory.`), {
        statusCode: 409,
        code: "USER_ALREADY_EXISTS",
      });
    }
    if (cleanEmail === input.actorEmail.toLowerCase().trim()) {
      throw Object.assign(new Error("Administrators cannot pre-assign themselves."), {
        statusCode: 403,
        code: "SELF_ROLE_CHANGE_FORBIDDEN",
      });
    }

    const now = new Date().toISOString();
    const cleanReason = input.reason ? String(input.reason).trim().slice(0, 240) : undefined;
    const isPrimary = cleanEmail === PRIMARY_ADMIN_EMAIL.toLowerCase();
    const record: ManagedUserRecord = {
      uid: null,
      email: cleanEmail,
      displayName: (input.displayName?.trim() || cleanEmail.split("@")[0]).slice(0, 120),
      role: isPrimary ? "ADMIN" : normalizedRole,
      status: "ACTIVE",
      preAssigned: true,
      reason: cleanReason,
      assignedBy: input.actorEmail.toLowerCase().trim(),
      assignedAt: now,
      updatedBy: input.actorEmail.toLowerCase().trim(),
      updatedAt: now,
      lastLoginAt: now,
      lastSeenAt: "Pending first sign-in",
      isPrimaryAdmin: isPrimary,
      immutableAdmin: isPrimary,
    };
    this.users.push(record);
    this.flushSync();
    auditLogService.record({
      actor: input.actorEmail,
      actorRole: "ADMIN",
      service: "AUTH_RBAC",
      action: "RBAC_USER_ADDED",
      severity: "HIGH",
      targetId: cleanEmail,
      requestId: input.requestId,
      summary: `Pre-assigned ${record.email} with role ${record.role}${cleanReason ? ` (Reason: ${cleanReason})` : ""}`,
      metadata: { reason: cleanReason, role: record.role, preAssigned: true },
    });
    return { ...record };
  }

  public upsertManagedUser(input: {
    email: string;
    uid?: string;
    displayName?: string;
    role: RbacRole;
    reason?: string;
    actorEmail: string;
    actorUid?: string | null;
    requestId?: string;
  }): ManagedUserRecord {
    const cleanEmail = String(input.email || "").toLowerCase().trim();
    if (!cleanEmail || !cleanEmail.includes("@") || cleanEmail.length > 256) {
      throw Object.assign(new Error("A valid target user email is required."), { statusCode: 400 });
    }
    const normalizedRole = normalizeRbacRole(input.role);
    if (!normalizedRole || !VALID_ROLES.has(normalizedRole)) {
      throw Object.assign(new Error(`Invalid role "${String(input.role)}".`), { statusCode: 400 });
    }

    const existing = this.users.find(
      (u) => u.email === cleanEmail || (input.uid && u.uid === input.uid)
    );
    if (existing) {
      return this.updateUserAccess({
        actorEmail: input.actorEmail,
        actorUid: input.actorUid || null,
        targetIdentifier: existing.uid || existing.email,
        role: normalizedRole,
        reason: input.reason,
        requestId: input.requestId,
      });
    }

    if (cleanEmail === input.actorEmail.toLowerCase().trim()) {
      auditLogService.record({
        actor: input.actorEmail,
        actorRole: "ADMIN",
        service: "AUTH_RBAC",
        action: "PRIVILEGE_ESCALATION_BLOCKED",
        severity: "HIGH",
        requestId: input.requestId,
        summary: `Blocked self-role assignment attempt by ${input.actorEmail}`,
      });
      throw Object.assign(new Error("Users cannot modify their own RBAC role."), {
        statusCode: 403,
        code: "SELF_ROLE_CHANGE_FORBIDDEN",
      });
    }

    const now = new Date().toISOString();
    const isPrimary = cleanEmail === PRIMARY_ADMIN_EMAIL.toLowerCase();
    const uidVal = input.uid && input.uid.trim() ? input.uid.trim() : null;
    const record: ManagedUserRecord = {
      uid: uidVal,
      email: cleanEmail,
      displayName: (input.displayName || cleanEmail.split("@")[0]).slice(0, 120),
      role: isPrimary ? "ADMIN" : normalizedRole,
      status: "ACTIVE",
      preAssigned: uidVal === null,
      reason: input.reason ? String(input.reason).trim().slice(0, 240) : undefined,
      assignedBy: input.actorEmail.toLowerCase().trim(),
      assignedAt: now,
      updatedBy: input.actorEmail.toLowerCase().trim(),
      updatedAt: now,
      lastLoginAt: now,
      lastSeenAt: uidVal ? now : "Pending first sign-in",
      isPrimaryAdmin: isPrimary,
      immutableAdmin: isPrimary,
    };
    this.users.push(record);
    this.flushSync();
    auditLogService.record({
      actor: input.actorEmail,
      actorRole: "ADMIN",
      service: "AUTH_RBAC",
      action: "RBAC_USER_ADDED",
      severity: "HIGH",
      targetId: record.uid || record.email,
      requestId: input.requestId,
      summary: `Provisioned ${record.email} with role ${record.role}`,
    });
    return { ...record };
  }

  public updateUserAccess(input: {
    actorEmail: string;
    actorUid: string | null;
    targetIdentifier: string;
    role?: unknown;
    status?: unknown;
    reason?: unknown;
    requestId?: string;
  }): ManagedUserRecord {
    const targetKey = decodeURIComponent(String(input.targetIdentifier || "")).trim().toLowerCase();
    const target = this.users.find(
      (u) => (u.uid && u.uid.toLowerCase() === targetKey) || u.email.toLowerCase() === targetKey
    );
    if (!target) {
      throw Object.assign(new Error("Target user record not found."), {
        statusCode: 404,
        code: "USER_NOT_FOUND",
      });
    }

    const nextRole = input.role !== undefined ? normalizeRbacRole(input.role) : target.role;
    if (!nextRole || !VALID_ROLES.has(nextRole)) {
      throw Object.assign(
        new Error("Role must be ADMIN, SOC_ANALYST, or SECURITY_VIEWER."),
        { statusCode: 400, code: "INVALID_ROLE" }
      );
    }

    const nextStatus = input.status !== undefined ? normalizeRbacStatus(input.status) : target.status;
    if (!nextStatus) {
      throw Object.assign(
        new Error("Status must be ACTIVE or SUSPENDED."),
        { statusCode: 400, code: "INVALID_STATUS" }
      );
    }

    const cleanReason =
      typeof input.reason === "string" && input.reason.trim()
        ? input.reason.trim().slice(0, 240)
        : undefined;

    const actorClean = input.actorEmail.toLowerCase().trim();
    if (
      target.email.toLowerCase() === actorClean ||
      (input.actorUid && target.uid && target.uid === input.actorUid)
    ) {
      auditLogService.record({
        actor: input.actorEmail,
        actorRole: "ADMIN",
        service: "AUTH_RBAC",
        action: "PRIVILEGE_ESCALATION_BLOCKED",
        severity: "CRITICAL",
        targetId: target.uid || target.email,
        requestId: input.requestId,
        summary: `Blocked self-role/status modification attempt (${target.email} -> ${nextRole}/${nextStatus})`,
      });
      throw Object.assign(
        new Error("Privilege-escalation safeguard: administrators cannot modify or suspend their own account."),
        { statusCode: 403, code: "SELF_ROLE_CHANGE_FORBIDDEN" }
      );
    }

    const isPrimary = Boolean(
      target.immutableAdmin || target.isPrimaryAdmin || target.email.toLowerCase() === PRIMARY_ADMIN_EMAIL.toLowerCase()
    );
    if (isPrimary && (nextRole !== "ADMIN" || nextStatus !== "ACTIVE")) {
      auditLogService.record({
        actor: input.actorEmail,
        actorRole: "ADMIN",
        service: "AUTH_RBAC",
        action: "PRIVILEGE_ESCALATION_BLOCKED",
        severity: "CRITICAL",
        targetId: target.uid || target.email,
        requestId: input.requestId,
        summary: `Blocked demotion or suspension of immutable primary admin (${target.email})`,
      });
      throw Object.assign(
        new Error("Primary administrator account cannot be demoted or suspended."),
        { statusCode: 403, code: "PRIMARY_ADMIN_IMMUTABLE" }
      );
    }

    // Enforce last-active-admin safeguard
    const wasActiveAdmin = target.role === "ADMIN" && target.status === "ACTIVE";
    const remainsActiveAdmin = nextRole === "ADMIN" && nextStatus === "ACTIVE";
    if (wasActiveAdmin && !remainsActiveAdmin) {
      const remainingActiveAdmins = this.users.filter(
        (u) => u.email !== target.email && u.role === "ADMIN" && u.status === "ACTIVE"
      ).length;
      if (remainingActiveAdmins < 1) {
        throw Object.assign(
          new Error("Cannot demote or suspend the last active administrator."),
          { statusCode: 409, code: "LAST_ADMIN_PROTECTED" }
        );
      }
    }

    const prevRole = target.role;
    const prevStatus = target.status;
    const now = new Date().toISOString();

    target.role = nextRole;
    target.status = nextStatus;
    if (cleanReason !== undefined) {
      target.reason = cleanReason;
    }
    target.assignedBy = actorClean;
    target.assignedAt = now;
    target.updatedBy = actorClean;
    target.updatedAt = now;
    this.flushSync();

    if (prevRole !== nextRole) {
      auditLogService.record({
        actor: input.actorEmail,
        actorRole: "ADMIN",
        service: "AUTH_RBAC",
        action: "RBAC_ROLE_CHANGED",
        severity: "HIGH",
        targetId: target.uid || target.email,
        requestId: input.requestId,
        summary: `Changed role for ${target.email}: ${prevRole} -> ${nextRole}${cleanReason ? ` (Reason: ${cleanReason})` : ""}`,
        metadata: { previousRole: prevRole, newRole: nextRole, reason: cleanReason },
      });
    }
    if (prevStatus !== nextStatus) {
      const action = nextStatus === "SUSPENDED" ? "RBAC_USER_SUSPENDED" : "RBAC_USER_REACTIVATED";
      auditLogService.record({
        actor: input.actorEmail,
        actorRole: "ADMIN",
        service: "AUTH_RBAC",
        action,
        severity: nextStatus === "SUSPENDED" ? "CRITICAL" : "HIGH",
        targetId: target.uid || target.email,
        requestId: input.requestId,
        summary: `${nextStatus === "SUSPENDED" ? "Suspended" : "Reactivated"} user ${target.email}${cleanReason ? ` (Reason: ${cleanReason})` : ""}`,
        metadata: { previousStatus: prevStatus, newStatus: nextStatus, reason: cleanReason },
      });
    }

    return { ...target };
  }

  public assignUserRole(input: {
    actorEmail: string;
    actorUid: string | null;
    targetIdentifier: string;
    newRole: unknown;
    reason?: unknown;
    requestId?: string;
  }): ManagedUserRecord {
    return this.updateUserAccess({
      actorEmail: input.actorEmail,
      actorUid: input.actorUid,
      targetIdentifier: input.targetIdentifier,
      role: input.newRole,
      reason: input.reason,
      requestId: input.requestId,
    });
  }
}

export const rbacService = new RbacService();
