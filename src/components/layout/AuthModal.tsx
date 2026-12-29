import React, { useState, useEffect } from "react";
import { X, Eye, EyeOff, AlertCircle } from "lucide-react";
import { useAuth } from "../../context/AuthContext";
import CyberShieldLogo from "../common/CyberShieldLogo";

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export default function AuthModal({ isOpen, onClose }: AuthModalProps) {
  const { 
    user, 
    isAdmin, 
    signInWithGoogle, 
    signInWithEmail, 
    signUpWithEmail, 
    logout, 
    deleteCurrentAccount 
  } = useAuth();

  const [authMode, setAuthMode] = useState<"email" | "google">("google");
  const [isRegistering, setIsRegistering] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [loadingAction, setLoadingAction] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [needsPasswordReauth, setNeedsPasswordReauth] = useState(false);
  const [deletePassword, setDeletePassword] = useState("");

  const clearFormFields = () => {
    setEmail("");
    setPassword("");
    setDeletePassword("");
    setConfirmDelete(false);
    setNeedsPasswordReauth(false);
    setErrorMsg(null);
    setShowPassword(false);
  };

  useEffect(() => {
    if (!isOpen) {
      clearFormFields();
    } else if (!user) {
      setEmail("");
      setPassword("");
    }
  }, [isOpen, user]);

  if (!isOpen) return null;

  const handleGoogleSignIn = async () => {
    setErrorMsg(null);
    setLoadingAction(true);
    try {
      await signInWithGoogle();
      clearFormFields();
      onClose();
    } catch (e: any) {
      setErrorMsg(e.message || "Failed to sign in with Google.");
    } finally {
      setLoadingAction(false);
    }
  };

  const handleEmailAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    const activeEmail = email.trim();
    if (!activeEmail || !activeEmail.includes("@")) {
      setErrorMsg("Please enter a valid email address.");
      return;
    }

    if (password.length < 6) {
      setErrorMsg("Password must be at least 6 characters.");
      return;
    }

    setLoadingAction(true);
    try {
      if (isRegistering) {
        await signUpWithEmail(activeEmail, password);
      } else {
        await signInWithEmail(activeEmail, password);
      }
      clearFormFields();
      onClose();
    } catch (e: any) {
      const message = e.message || "Authentication failed. Please verify credentials.";
      setErrorMsg(message);
      if (message.toLowerCase().includes("not enabled in firebase")) {
        setAuthMode("google");
      }
    } finally {
      setLoadingAction(false);
    }
  };

  const handleLogout = async () => {
    clearFormFields();
    await logout();
  };

  const handleDeleteAccount = async () => {
    if (loadingAction) return;
    setLoadingAction(true);
    setErrorMsg(null);
    try {
      await deleteCurrentAccount(needsPasswordReauth ? deletePassword : undefined);
      clearFormFields();
      onClose();
    } catch (e: any) {
      const message = e.message || "Failed to delete account.";
      setErrorMsg(message);
      const isPasswordProvider = user?.providerData?.some((p) => p.providerId === "password") ?? false;
      if (e?.code === "auth/requires-recent-login" && isPasswordProvider) {
        setNeedsPasswordReauth(true);
      }
    } finally {
      setLoadingAction(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in duration-200">
      <div 
        className="w-full max-w-md bg-[#0a0a0a] border border-[#1f1f1f] rounded-2xl shadow-2xl p-6 relative overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top gradient highlight matching screenshot */}
        <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-emerald-500 via-cyan-500 to-indigo-500" />

        {/* Modal Header */}
        <div className="flex items-center justify-between pb-4 border-b border-[#1c1c1c] mb-5">
          <div className="flex items-center space-x-3">
            <CyberShieldLogo size={32} />
            <div>
              <h2 className="text-base font-bold text-white tracking-tight">CyberShield</h2>
              <p className="text-xs text-zinc-400">Authentication & Identity Management</p>
            </div>
          </div>
          <button 
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-900 border border-[#242424] transition-colors cursor-pointer"
            aria-label="Close"
          >
            <X size={16} />
          </button>
        </div>

        {errorMsg && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-start gap-2">
            <AlertCircle size={15} className="shrink-0 mt-0.5 text-rose-400" />
            <div>{errorMsg}</div>
          </div>
        )}

        {user ? (
          /* Logged In View */
          <div className="space-y-4">
            <div className="p-4 bg-[#121212] border border-[#242424] rounded-xl flex items-center space-x-3">
              <div className="w-11 h-11 rounded-full bg-zinc-800 border border-zinc-700 flex items-center justify-center font-bold text-zinc-300 font-mono text-base">
                {user.email ? user.email.charAt(0).toUpperCase() : "U"}
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-xs font-bold text-zinc-100 truncate">
                  {user.displayName || (user as any)?.name || user.email?.split("@")[0]}
                </p>
                <p className="text-[11px] text-zinc-400 truncate font-mono">{user.email}</p>
                <div className="mt-1 flex items-center space-x-2">
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                    isAdmin 
                      ? "bg-emerald-950/80 text-emerald-400 border-emerald-700" 
                      : "bg-blue-950/80 text-blue-400 border-blue-700"
                  }`}>
                    {isAdmin ? "Administrator" : "SOC Analyst"}
                  </span>
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded border bg-emerald-950/60 text-emerald-400 border-emerald-800">
                    Active
                  </span>
                </div>
              </div>
            </div>

            {confirmDelete ? (
              <div className="p-4 bg-rose-950/30 border border-rose-900/50 rounded-xl space-y-3 text-xs">
                <p className="text-rose-400 font-bold uppercase tracking-wider">
                  Confirm Account Deletion
                </p>
                <p className="text-zinc-300 leading-relaxed">
                  Are you sure you want to permanently delete your account? This action cannot be undone.
                </p>
                {needsPasswordReauth && (
                  <div className="space-y-1.5">
                    <label className="block text-[10px] text-zinc-400 font-mono uppercase">
                      Confirm Current Password
                    </label>
                    <input
                      type="password"
                      value={deletePassword}
                      onChange={(e) => setDeletePassword(e.target.value)}
                      placeholder="Enter your password"
                      className="w-full bg-[#121212] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-white placeholder-zinc-600 focus:outline-none focus:border-rose-500 font-mono"
                    />
                  </div>
                )}
                <div className="flex gap-2 pt-1">
                  <button
                    onClick={() => {
                      setErrorMsg(null);
                      setConfirmDelete(false);
                      setNeedsPasswordReauth(false);
                      setDeletePassword("");
                    }}
                    disabled={loadingAction}
                    className="flex-1 py-2 px-3 bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 rounded font-medium text-xs transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={handleDeleteAccount}
                    disabled={loadingAction || (needsPasswordReauth && !deletePassword)}
                    className="flex-1 py-2 px-3 bg-rose-600 hover:bg-rose-500 text-white rounded font-bold text-xs transition-colors flex items-center justify-center cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed"
                  >
                    <span>
                      {loadingAction
                        ? "Deleting..."
                        : needsPasswordReauth
                        ? "Verify & Delete"
                        : "Delete Permanently"}
                    </span>
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-2 pt-2">
                <button
                  onClick={onClose}
                  className="w-full py-2.5 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs transition-colors cursor-pointer shadow-sm"
                >
                  Continue to SOC Dashboard
                </button>

                <div className="flex gap-2 pt-2">
                  <button
                    onClick={handleLogout}
                    className="flex-1 py-2 px-3 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-300 text-xs font-medium border border-zinc-800 transition-colors cursor-pointer"
                  >
                    Sign Out
                  </button>
                  <button
                    onClick={() => setConfirmDelete(true)}
                    className="flex-1 py-2 px-3 rounded-lg bg-rose-950/20 hover:bg-rose-950/40 text-rose-400 text-xs font-medium border border-rose-900/40 transition-colors cursor-pointer"
                  >
                    Delete Account
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : (
          /* Not Logged In - Form matching Image 7 (1_fd0abcec.png) */
          <div className="space-y-4">
            {/* Pill Tabs: Email & Password vs Google Sign In */}
            <div className="grid grid-cols-2 p-1 bg-[#121212] border border-[#222] rounded-xl text-xs font-semibold">
              <button
                type="button"
                onClick={() => setAuthMode("email")}
                className={`py-2 px-3 rounded-lg transition-all cursor-pointer ${
                  authMode === "email"
                    ? "bg-[#222] text-white shadow-xs"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                Email & Password
              </button>
              <button
                type="button"
                onClick={() => setAuthMode("google")}
                className={`py-2 px-3 rounded-lg transition-all cursor-pointer ${
                  authMode === "google"
                    ? "bg-[#222] text-white shadow-xs"
                    : "text-zinc-400 hover:text-white"
                }`}
              >
                Google Sign In
              </button>
            </div>

            {authMode === "google" ? (
              <div className="py-4 space-y-4 text-center">
                <p className="text-xs text-zinc-400">
                  Authenticate instantly using your verified Google Workspace identity.
                </p>
                <button
                  type="button"
                  onClick={handleGoogleSignIn}
                  disabled={loadingAction}
                  className="w-full flex items-center justify-center space-x-3 py-3 px-4 rounded-xl bg-white hover:bg-zinc-100 text-zinc-900 font-bold text-xs transition-all shadow-md cursor-pointer"
                >
                  <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24">
                    <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                    <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
                    <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z" />
                    <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z" />
                  </svg>
                  <span>{loadingAction ? "Connecting to Google..." : "Continue with Google"}</span>
                </button>
              </div>
            ) : (
              <form onSubmit={handleEmailAuth} autoComplete="off" className="space-y-4 pt-1">
                <div>
                  <label className="block text-[11px] text-zinc-400 font-medium mb-1.5">
                    Email Address
                  </label>
                  <input
                    type="email"
                    name="cybershield_login_email"
                    autoComplete="off"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="name@company.com"
                    className="w-full bg-[#121212] border border-[#242424] rounded-xl px-3.5 py-2.5 text-xs text-white placeholder-zinc-600 focus:outline-none focus:border-emerald-500 font-mono"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-zinc-400 font-medium mb-1.5">
                    Password
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? "text" : "password"}
                      name="cybershield_login_password"
                      autoComplete="new-password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••"
                      className="w-full bg-[#121212] border border-[#242424] rounded-xl pl-3.5 pr-10 py-2.5 text-xs text-white placeholder-zinc-600 focus:outline-none focus:border-emerald-500 font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 p-1 cursor-pointer"
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                  <p className="text-[10px] text-zinc-500 mt-1.5">
                    Minimum 6 characters required.
                  </p>
                </div>

                <button
                  type="submit"
                  disabled={loadingAction}
                  className="w-full py-2.5 px-4 rounded-xl bg-[#059669] hover:bg-[#10b981] text-white font-bold text-xs transition-colors cursor-pointer shadow-xs disabled:opacity-50"
                >
                  {loadingAction ? "Authenticating..." : isRegistering ? "Create Account" : "Sign In"}
                </button>

                <div className="text-center pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setIsRegistering(!isRegistering);
                      setErrorMsg(null);
                    }}
                    className="text-xs text-zinc-400 hover:text-white transition-colors cursor-pointer"
                  >
                    {isRegistering
                      ? "Already have an account? Sign In"
                      : "Don't have an account? Create one"}
                  </button>
                </div>

                <div className="pt-2 border-t border-[#1a1a1a] text-center">
                  <p className="text-[10px] text-zinc-600 font-mono">
                    Secure SOC authentication portal with end-to-end credential verification.
                  </p>
                </div>
              </form>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
