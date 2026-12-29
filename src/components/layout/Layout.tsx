import React, { useState, useEffect } from "react";
import { Settings, Bell, Moon, Sun, Zap, Menu, X, Lock } from "lucide-react";
import { useAuth } from "../../context/AuthContext";
import AuthModal from "./AuthModal";
import QuickScanModal from "../common/QuickScanModal";
import CyberShieldLogo from "../common/CyberShieldLogo";
import CooldownBanner from "../common/CooldownBanner";

interface LayoutProps {
  children: React.ReactNode;
  activeTab: string;
  setActiveTab: (tab: string) => void;
  systemStatus: string;
  criticalAlertsCount?: number;
  isDarkMode?: boolean;
  toggleTheme?: () => void;
  searchQuery?: string;
  setSearchQuery?: (q: string) => void;
  onLogout?: () => void;
}

export default function Layout({
  children,
  activeTab,
  setActiveTab,
  criticalAlertsCount = 0,
  isDarkMode = true,
  toggleTheme,
}: LayoutProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [quickScanOpen, setQuickScanOpen] = useState(false);
  const { user, isAdmin, isReadOnly, rbacRole } = useAuth();

  // Global keyboard shortcut (⌘K / Ctrl+K) & event to open Quick Threat Scan from anywhere
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (!isReadOnly) {
          setQuickScanOpen((prev) => !prev);
        }
      }
    };
    const handleCustomOpen = () => {
      if (!isReadOnly) setQuickScanOpen(true);
    };

    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("open-quick-scan", handleCustomOpen);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("open-quick-scan", handleCustomOpen);
    };
  }, [isReadOnly]);

  const navItems = [
    { id: "dashboard", label: "SOC Dashboard" },
    { id: "phishing", label: "Phishing Detection" },
    { id: "emailPhishing", label: "Email Phishing" },
    { id: "malware", label: "Malware Forensics" },
    { id: "network", label: "Network Telemetry" },
    { id: "threatIntel", label: "Threat Intelligence" },
    { id: "alerts", label: "Security Alerts" },
    ...(isAdmin
      ? [
          { id: "mlPerformance", label: "ML Performance" },
          { id: "adminControl", label: "System & Admin" },
        ]
      : []),
  ];

  return (
    <div className="flex h-screen bg-[#030303] text-zinc-100 font-sans antialiased overflow-hidden selection:bg-emerald-600 selection:text-white">
      <AuthModal isOpen={authModalOpen} onClose={() => setAuthModalOpen(false)} />
      <QuickScanModal
        isOpen={quickScanOpen}
        onClose={() => setQuickScanOpen(false)}
        onNavigateToView={(viewId) => {
          setActiveTab(viewId);
          setQuickScanOpen(false);
        }}
      />

      {/* Mobile sidebar backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/80 z-40 md:hidden backdrop-blur-xs transition-opacity duration-200"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Left Sidebar */}
      <aside
        className={`
          fixed md:static inset-y-0 left-0 z-50
          w-64 bg-[#050505] border-r border-[#1a1a1a] flex flex-col justify-between
          transform transition-transform duration-200 ease-in-out shadow-2xl md:shadow-none
          ${sidebarOpen ? "translate-x-0" : "-translate-x-full md:translate-x-0"}
        `}
      >
        <div className="flex flex-col flex-1 overflow-y-auto">
          {/* Header Brand */}
          <div className="p-5 flex items-center justify-between shrink-0">
            <div className="flex items-center space-x-3 cursor-pointer" onClick={() => setActiveTab("dashboard")}>
              <CyberShieldLogo className="w-8 h-8 shrink-0 drop-shadow-[0_0_8px_rgba(0,210,255,0.4)]" />
              <div>
                <h1 className="text-sm font-bold tracking-tight text-white">CyberShield</h1>
                <p className="text-[10px] text-zinc-500 font-mono">Real-Time Threat Intelligence</p>
              </div>
            </div>
            <button
              onClick={() => setSidebarOpen(false)}
              className="md:hidden p-1 text-zinc-400 hover:text-white"
            >
              <X size={18} />
            </button>
          </div>

          {/* Quick Threat Scan Button */}
          <div className="px-4 pb-3">
            <button
              onClick={() => !isReadOnly && setQuickScanOpen(true)}
              disabled={isReadOnly}
              className="w-full py-2.5 px-3.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 disabled:opacity-45 disabled:cursor-not-allowed text-emerald-400 font-mono text-xs font-bold flex items-center space-x-2 transition-all cursor-pointer shadow-xs"
              title={isReadOnly ? "Quick Scan disabled in Read-Only Security Viewer mode" : "Instant Unified Threat Scan (⌘K)"}
            >
              <Zap size={14} className="text-emerald-400" />
              <span>{isReadOnly ? "Quick Scan (Locked)" : "Quick Threat Scan"}</span>
            </button>
          </div>

          {/* Navigation Items */}
          <nav className="px-3 py-1 space-y-1.5 flex-1">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setActiveTab(item.id);
                    setSidebarOpen(false);
                  }}
                  className={`w-full text-left px-3.5 py-2.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                    isActive
                      ? "bg-[#181818] text-white border border-[#2a2a2a] shadow-inner"
                      : "text-zinc-400 hover:text-white hover:bg-[#121212]"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Sidebar Footer */}
        <div className="p-4 border-t border-[#1a1a1a] flex items-center space-x-2 shrink-0 bg-[#050505]">
          <button
            onClick={() => setAuthModalOpen(true)}
            className="flex-1 py-2 px-3 rounded-lg bg-[#141414] hover:bg-[#1f1f1f] border border-[#262626] text-xs font-semibold text-zinc-200 transition-colors text-center cursor-pointer truncate"
          >
            {user ? (user.displayName || (user as any)?.name || user.email?.split("@")[0] || "User") : "Sign In"}
          </button>
          <button
            onClick={() => setActiveTab("alerts")}
            className="p-2 rounded-lg bg-[#141414] hover:bg-[#1f1f1f] border border-[#262626] text-zinc-400 hover:text-white relative transition-colors cursor-pointer"
            title="Security Alerts"
          >
            <Bell size={16} />
            {criticalAlertsCount > 0 && (
              <span className="absolute -top-1 -right-1 min-w-4 h-4 px-1 rounded-full bg-red-600 text-white font-bold text-[9px] flex items-center justify-center">
                {criticalAlertsCount > 99 ? "99+" : criticalAlertsCount}
              </span>
            )}
          </button>
          <button
            onClick={() => setActiveTab("settings")}
            className="p-2 rounded-lg bg-[#141414] hover:bg-[#1f1f1f] border border-[#262626] text-zinc-400 hover:text-white transition-colors cursor-pointer"
            title="System Settings"
          >
            <Settings size={16} />
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#030303]">
        {/* Top-Right Utility Header */}
        <header className="h-14 px-6 flex items-center justify-between md:justify-end shrink-0 border-b border-[#141414] bg-[#050505]/60 backdrop-blur-md">
          <button
            onClick={() => setSidebarOpen(true)}
            className="md:hidden p-2 rounded-lg text-zinc-400 hover:text-white hover:bg-[#1a1a1a]"
            title="Open Menu"
          >
            <Menu size={20} />
          </button>

          <div className="flex items-center space-x-3">
            <span
              className={`hidden sm:inline-flex items-center px-2.5 py-1 rounded-md border text-[10px] font-mono font-bold uppercase ${
                rbacRole === "ADMIN"
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                  : rbacRole === "SOC_ANALYST"
                  ? "bg-blue-500/10 border-blue-500/30 text-blue-400"
                  : rbacRole === "SECURITY_VIEWER"
                  ? "bg-amber-500/10 border-amber-500/30 text-amber-400"
                  : "bg-zinc-900 border-zinc-800 text-zinc-400"
              }`}
            >
              {rbacRole.replace("_", " ")}
            </span>
            <button
              onClick={toggleTheme}
              className="p-2 rounded-lg bg-[#141414] hover:bg-[#1f1f1f] border border-[#262626] text-amber-400 hover:text-amber-300 transition-colors cursor-pointer"
              title={isDarkMode ? "Switch to Light Mode" : "Switch to Dark Mode"}
            >
              {isDarkMode ? <Sun size={16} /> : <Moon size={16} />}
            </button>
            <button
              onClick={() => setAuthModalOpen(true)}
              className="px-4 py-2 rounded-lg bg-[#059669] hover:bg-[#047857] text-white text-xs font-bold transition-colors shadow-xs cursor-pointer"
            >
              {user ? (user.displayName || (user as any)?.name || user.email?.split("@")[0] || "User") : "Sign In"}
            </button>
          </div>
        </header>

        {/* Viewport */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8 bg-[#030303]">
          <div className="max-w-7xl mx-auto">
            {isReadOnly && (
              <div className="mb-4 px-4 py-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs font-mono flex items-center gap-2">
                <Lock size={13} className="shrink-0" />
                <span>Read-only SECURITY VIEWER mode active: dashboards and reports are accessible; scans and state mutations are disabled.</span>
              </div>
            )}
            <CooldownBanner />
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
