import React, { createContext, useContext, useEffect, useState } from "react";
import { 
  User, 
  signInWithPopup, 
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  deleteUser,
  reauthenticateWithPopup,
  reauthenticateWithCredential,
  EmailAuthProvider,
  signOut, 
  onAuthStateChanged,
  browserPopupRedirectResolver
} from "firebase/auth";
import { doc, setDoc, deleteDoc } from "firebase/firestore";
import { auth, db, googleProvider } from "../services/firebase";
import { deleteAccountApi, fetchAuthSessionApi } from "../services/api";
import { testFirestoreConnection } from "../services/firestorePersistence";
import type { RbacRole } from "../types";

export const ADMIN_EMAIL = "abhirajcsecec@gmail.com";

interface AuthContextType {
  user: User | null;
  loading: boolean;
  role: "admin" | "user" | null;
  rbacRole: RbacRole;
  isAdmin: boolean;
  isReadOnly: boolean;
  emailVerified: boolean;
  error: string | null;
  setError: (err: string | null) => void;
  refreshRole: () => Promise<void>;
  signInWithGoogle: () => Promise<void>;
  signInWithEmail: (email: string, password: string) => Promise<void>;
  signUpWithEmail: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  deleteCurrentAccount: (password?: string) => Promise<void>;
  resendVerificationEmail: () => Promise<boolean>;
  checkEmailVerificationStatus: () => Promise<boolean>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [serverRbacRole, setServerRbacRole] = useState<RbacRole | null>(null);

  useEffect(() => {
    void testFirestoreConnection();
  }, []);

  const currentUserEmail = user?.email?.toLowerCase().trim() || "";
  const isPrimaryAdminEmail = currentUserEmail === ADMIN_EMAIL.toLowerCase();
  const rbacRole: RbacRole = !user
    ? "GUEST"
    : serverRbacRole && serverRbacRole !== "GUEST"
    ? serverRbacRole
    : isPrimaryAdminEmail
    ? "ADMIN"
    : "SOC_ANALYST";
  const isAdmin = rbacRole === "ADMIN";
  const isReadOnly = rbacRole === "SECURITY_VIEWER";
  const role = user ? (isAdmin ? "admin" : "user") : null;
  // All authenticated users have immediate, full access without OTP or verification requirements
  const emailVerified = !!user;

  const refreshRole = async () => {
    const currentUser = auth.currentUser;
    if (!currentUser) {
      setServerRbacRole(null);
      return;
    }
    try {
      const session = await fetchAuthSessionApi();
      if (session?.rbacRole) {
        setServerRbacRole(session.rbacRole);
      }
    } catch {
      // Fallback to deterministic role resolution
    }
  };

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (currentUser) => {
      setUser(currentUser);
      setLoading(false);

      if (currentUser && currentUser.email) {
        const userIsAdmin = currentUser.email.toLowerCase() === ADMIN_EMAIL.toLowerCase();
        let resolvedRbac: RbacRole = userIsAdmin ? "ADMIN" : "SOC_ANALYST";
        setServerRbacRole(resolvedRbac);

        try {
          const session = await fetchAuthSessionApi();
          if (session?.rbacRole && session.rbacRole !== "GUEST") {
            resolvedRbac = session.rbacRole;
            setServerRbacRole(resolvedRbac);
          }
        } catch (sessErr: any) {
          if (sessErr?.status === 403 || /suspended/i.test(String(sessErr?.message || ""))) {
            resolvedRbac = "SECURITY_VIEWER";
            setServerRbacRole("SECURITY_VIEWER");
            setError(sessErr?.message || "Account is suspended by an administrator.");
          }
        }

        const assignedRole = resolvedRbac === "ADMIN" ? "admin" : "user";

        try {
          localStorage.setItem("cybershield_user", JSON.stringify({
            email: currentUser.email,
            uid: currentUser.uid,
            displayName: currentUser.displayName || currentUser.email.split("@")[0],
            role: assignedRole,
            rbacRole: resolvedRbac,
            emailVerified: true,
          }));
        } catch {}

        try {
          await setDoc(
            doc(db, "users", currentUser.uid),
            {
              uid: currentUser.uid,
              email: currentUser.email,
              displayName: currentUser.displayName || currentUser.email.split("@")[0],
              photoURL: currentUser.photoURL || "",
              role: assignedRole,
              rbacRole: resolvedRbac,
              emailVerified: true,
              lastLoginAt: new Date().toISOString(),
            },
            { merge: true }
          );

          if (resolvedRbac === "ADMIN") {
            await setDoc(
              doc(db, "admins", currentUser.uid),
              {
                uid: currentUser.uid,
                email: currentUser.email,
                grantedAt: new Date().toISOString(),
              },
              { merge: true }
            );
          }
        } catch (err) {
          console.warn("Could not sync profile to Firestore:", err);
        }
      } else {
        setServerRbacRole(null);
        try {
          localStorage.removeItem("cybershield_user");
          localStorage.removeItem("cybershield_token");
        } catch {}
      }
    });

    return () => unsubscribe();
  }, []);

  const signInWithGoogle = async () => {
    setError(null);
    try {
      const result = await signInWithPopup(auth, googleProvider, browserPopupRedirectResolver);
      setUser(result.user);
    } catch (err: any) {
      console.error("Google sign in error:", err);
      const msg = err.message || "Failed to sign in with Google";
      setError(msg);
      throw new Error(msg);
    }
  };

  const signInWithEmail = async (email: string, password: string) => {
    setError(null);
    const normalizedEmail = email.trim();
    try {
      const cred = await signInWithEmailAndPassword(auth, normalizedEmail, password);
      setUser(cred.user);
    } catch (err: any) {
      let msg = err.message || "Failed to sign in. Please verify your credentials.";
      if (err.code === "auth/operation-not-allowed") {
        msg = "Email/Password sign-in is not enabled in Firebase Authentication. Please use Google Sign In or enable Email/Password in your Firebase Console.";
      } else if (
        err.code === "auth/invalid-credential" || 
        err.code === "auth/user-not-found" || 
        err.code === "auth/wrong-password"
      ) {
        msg = "Invalid email or password. Please check your credentials.";
      } else if (err.code === "auth/invalid-email") {
        msg = "Please enter a valid email address.";
      } else if (err.code === "auth/too-many-requests") {
        msg = "Too many failed attempts. Please try again later.";
      } else {
        console.error("Firebase sign in error:", err);
      }
      setError(msg);
      throw new Error(msg);
    }
  };

  const signUpWithEmail = async (email: string, password: string) => {
    setError(null);
    const normalizedEmail = email.trim();
    try {
      const cred = await createUserWithEmailAndPassword(auth, normalizedEmail, password);
      setUser(cred.user);
    } catch (err: any) {
      let msg = err.message || "Failed to register account.";
      if (err.code === "auth/operation-not-allowed") {
        msg = "Email/Password registration is not enabled in Firebase Authentication. Please use Google Sign In or enable Email/Password in your Firebase Console.";
      } else if (err.code === "auth/email-already-in-use") {
        msg = "This email is already registered. Please sign in instead.";
      } else if (err.code === "auth/weak-password") {
        msg = "Password should be at least 6 characters.";
      } else if (err.code === "auth/invalid-email") {
        msg = "Please enter a valid email address.";
      } else {
        console.error("Firebase registration error:", err);
      }
      setError(msg);
      throw new Error(msg);
    }
  };

  const logout = async () => {
    try {
      try {
        localStorage.removeItem("cybershield_user");
        localStorage.removeItem("cybershield_token");
      } catch {}
      await signOut(auth);
      setUser(null);
    } catch (err: any) {
      console.error("Sign out error:", err);
      setError(err.message || "Failed to sign out");
    }
  };

  const withTimeout = async <T,>(promise: Promise<T>, ms: number, label: string): Promise<T> => {
    let timer: number | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_, reject) => {
          timer = window.setTimeout(() => {
            reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`));
          }, ms);
        }),
      ]);
    } finally {
      if (timer !== undefined) window.clearTimeout(timer);
    }
  };

  const isGoogleUser = (currentUser: User) =>
    currentUser.providerData?.some((p) => p.providerId === "google.com") ?? false;

  const clearLocalSession = () => {
    try {
      localStorage.removeItem("cybershield_user");
      localStorage.removeItem("cybershield_token");
    } catch {}
  };

  const isEmailPasswordUser = (currentUser: User) =>
    currentUser.providerData?.some((p) => p.providerId === "password") ?? false;

  const isRecentLoginFresh = (currentUser: User): boolean => {
    const lastSignIn = currentUser.metadata?.lastSignInTime;
    if (!lastSignIn) return false;
    const lastMs = Date.parse(lastSignIn);
    return Number.isFinite(lastMs) && Date.now() - lastMs < 4 * 60 * 1000;
  };

  const makeReauthError = (message: string) => {
    const err = new Error(message) as Error & { code?: string };
    err.code = "auth/requires-recent-login";
    return err;
  };

  const deleteCurrentAccount = async (password?: string) => {
    setError(null);
    const currentUser = auth.currentUser;
    const email = currentUser?.email || user?.email || "";
    if (!currentUser) {
      if (email) {
        try {
          await deleteAccountApi(email);
        } catch (e) {
          console.warn("Server account purge warning:", e);
        }
      }
      clearLocalSession();
      setUser(null);
      return;
    }

    try {
      const uid = currentUser.uid;
      const usesGoogle = isGoogleUser(currentUser);
      const usesPassword = isEmailPasswordUser(currentUser);

      // Step 1: Synchronously check sign-in age (no await before popup!) so browsers never block Google re-auth.
      if (password && usesPassword && currentUser.email) {
        try {
          const credential = EmailAuthProvider.credential(currentUser.email, password);
          await withTimeout(
            reauthenticateWithCredential(currentUser, credential),
            10000,
            "Password verification"
          );
        } catch (credErr: any) {
          if (
            credErr?.code === "auth/wrong-password" ||
            credErr?.code === "auth/invalid-credential"
          ) {
            throw makeReauthError("Incorrect password. Please enter your current password to confirm deletion.");
          }
          if (credErr?.code === "auth/too-many-requests") {
            throw makeReauthError("Too many attempts. Please wait a moment and try again.");
          }
          throw makeReauthError(credErr?.message || "Password verification failed. Please try again.");
        }
      } else if (!isRecentLoginFresh(currentUser)) {
        if (usesGoogle) {
          try {
            await reauthenticateWithPopup(currentUser, googleProvider, browserPopupRedirectResolver);
          } catch (reauthErr: any) {
            if (
              reauthErr?.code === "auth/popup-closed-by-user" ||
              reauthErr?.code === "auth/cancelled-popup-request"
            ) {
              throw makeReauthError("Google verification was cancelled. Please verify your account to delete it.");
            }
            if (reauthErr?.code === "auth/popup-blocked") {
              throw makeReauthError("Browser blocked the Google verification popup. Please allow popups, or sign out and sign back in.");
            }
            if (reauthErr?.code === "auth/user-mismatch") {
              throw makeReauthError("Please verify with the same Google account that is currently signed in.");
            }
            throw makeReauthError("Please re-verify with Google or sign out and sign back in to delete your account.");
          }
        } else if (usesPassword) {
          throw makeReauthError("For security, please enter your password to confirm account deletion.");
        }
      }

      // Step 2: Best-effort Firestore profile deletion with strict timeout so offline/blocked DBs never hang
      try {
        await withTimeout(deleteDoc(doc(db, "users", uid)), 5000, "Firestore user profile delete");
      } catch (e) {
        console.warn("Firestore user doc deletion warning:", e);
      }

      if (email.toLowerCase() === ADMIN_EMAIL.toLowerCase()) {
        try {
          await withTimeout(deleteDoc(doc(db, "admins", uid)), 5000, "Firestore admin profile delete");
        } catch (e) {
          console.warn("Firestore admin doc deletion warning:", e);
        }
      }

      // Step 3: Delete Firebase Authentication user
      try {
        await withTimeout(deleteUser(currentUser), 10000, "Firebase account deletion");
      } catch (delErr: any) {
        if (delErr?.code === "auth/requires-recent-login") {
          throw makeReauthError(
            usesGoogle
              ? "Security verification expired. Please click Delete again to re-verify with Google, or sign out and sign back in."
              : "Security verification expired. Please enter your password or sign out, sign back in, and try again."
          );
        }
        console.warn("Firebase deleteUser warning:", delErr);
      }

      // Step 4: Purge server-side account record (AbortController-bounded)
      if (email) {
        try {
          await deleteAccountApi(email);
        } catch (e) {
          console.warn("Server account purge warning:", e);
        }
      }

      clearLocalSession();
      setUser(null);
    } catch (err: any) {
      const isExpectedReauth = err?.code === "auth/requires-recent-login";
      if (!isExpectedReauth) {
        console.error("Failed to delete user account:", err);
      } else {
        console.warn("Account deletion requires recent login:", err.message);
      }
      const message = err?.message || "Failed to delete account";
      setError(message);
      const outErr = new Error(message) as Error & { code?: string };
      if (err?.code) outErr.code = err.code;
      throw outErr;
    }
  };

  const resendVerificationEmail = async (): Promise<boolean> => {
    return true;
  };

  const checkEmailVerificationStatus = async (): Promise<boolean> => {
    return true;
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        role,
        rbacRole,
        isAdmin,
        isReadOnly,
        emailVerified,
        error,
        setError,
        refreshRole,
        signInWithGoogle,
        signInWithEmail,
        signUpWithEmail,
        logout,
        deleteCurrentAccount,
        resendVerificationEmail,
        checkEmailVerificationStatus,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
};
