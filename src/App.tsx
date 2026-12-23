import React, { useState, useEffect, Suspense } from "react";
import Layout from "./components/Layout";
import DashboardView from "./components/DashboardView";
import GuidedTour from "./components/GuidedTour";
import { lazyWithRetry } from "./utils/lazyWithRetry";
const PhishingView = lazyWithRetry(() => import("./components/PhishingView"));
const MalwareView = lazyWithRetry(() => import("./components/MalwareView"));
const VulnerabilityScannerView = lazyWithRetry(() => import("./components/VulnerabilityScannerView"));
const NetworkView = lazyWithRetry(() => import("./components/NetworkView"));
const ThreatIntelView = lazyWithRetry(() => import("./components/ThreatIntelView"));
const AlertsView = lazyWithRetry(() => import("./components/AlertsView"));
const SettingsView = lazyWithRetry(() => import("./components/SettingsView"));
const EmailPhishingView = lazyWithRetry(() => import("./components/EmailPhishingView"));
import { DashboardSummary, SecurityAlert, NetworkEvent, ThreatItem, PhishingScan, MalwareScan, EmailAnalysisResult } from "./types";
import {
  fetchDashboardSync,
  SCANS_UPDATED_EVENT,
} from "./services/api";
import { usePolledResource, broadcastTabSnapshot } from "./hooks/usePolledResource";
import { AuthProvider, useAuth } from "./context/AuthContext";
import ErrorBoundary from "./components/ErrorBoundary";

function MainApp() {
  const { user, loading: authLoading } = useAuth();
  const userEmail = user?.email || "";
  const [activeTab, setActiveTab] = useState("dashboard");
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [networkEvents, setNetworkEvents] = useState<NetworkEvent[]>([]);
  const [threatIntel, setThreatIntel] = useState<ThreatItem[]>([]);
  const [phishingScans, setPhishingScans] = useState<PhishingScan[]>([]);
  const [malwareScans, setMalwareScans] = useState<MalwareScan[]>([]);
  const [emailScans, setEmailScans] = useState<EmailAnalysisResult[]>([]);
  const [isDarkMode, setIsDarkMode] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("cybershield_theme");
      if (saved !== null) {
        return saved === "dark";
      }
      return true; // Default to dark cybersecurity SOC theme
    } catch {
      return true;
    }
  });
  const [searchQuery, setSearchQuery] = useState("");
  const [runTour] = useState(false);

  useEffect(() => {
    try {
      if (isDarkMode) {
        document.documentElement.classList.add("dark");
        document.body.classList.add("dark");
        document.documentElement.setAttribute("data-theme", "dark");
        document.documentElement.style.backgroundColor = "#030303";
        document.body.style.backgroundColor = "#030303";
        document.body.style.color = "#f4f4f5";
        localStorage.setItem("cybershield_theme", "dark");
      } else {
        document.documentElement.classList.remove("dark");
        document.body.classList.remove("dark");
        document.documentElement.setAttribute("data-theme", "light");
        document.documentElement.style.backgroundColor = "#f4f4f5";
        document.body.style.backgroundColor = "#f4f4f5";
        document.body.style.color = "#18181b";
        localStorage.setItem("cybershield_theme", "light");
      }
    } catch (e) {
      console.warn("Theme toggle error:", e);
    }
  }, [isDarkMode]);

  const applyDashboardData = (data: any) => {
    if (!data || typeof data !== "object") return;
    if (data.summary && typeof data.summary === "object") {
      setSummary(data.summary);
    }
    if (Array.isArray(data.alerts)) {
      setAlerts(data.alerts);
    }
    if (Array.isArray(data.networkEvents)) {
      setNetworkEvents(data.networkEvents);
    }
    if (Array.isArray(data.threatIntel)) {
      setThreatIntel(data.threatIntel);
    }
    if (userEmail) {
      setPhishingScans(Array.isArray(data.phishingScans) ? data.phishingScans : []);
      setMalwareScans(Array.isArray(data.malwareScans) ? data.malwareScans : []);
      setEmailScans(Array.isArray(data.emailScans) ? data.emailScans : []);
    } else {
      setPhishingScans([]);
      setMalwareScans([]);
      setEmailScans([]);
    }
  };

  const syncChannel = userEmail ? `dashboard_sync:${userEmail.toLowerCase()}` : "dashboard_sync:anon";

  usePolledResource({
    channel: syncChannel,
    enabled: !authLoading,
    intervalMs: 120_000,
    fetchImmediate: true,
    fetcher: (signal) => fetchDashboardSync(userEmail || undefined, false, signal),
    onData: (data) => applyDashboardData(data),
  });

  useEffect(() => {
    if (authLoading) return;
    let debounceTimer: number | undefined;
    let activeAbort: AbortController | null = null;

    const handleScansUpdated = () => {
      if (debounceTimer !== undefined) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        activeAbort?.abort();
        const controller = new AbortController();
        activeAbort = controller;
        fetchDashboardSync(userEmail || undefined, true, controller.signal)
          .then((data) => {
            if (!controller.signal.aborted && data) {
              applyDashboardData(data);
              broadcastTabSnapshot(syncChannel, data);
            }
          })
          .catch(() => {});
      }, 250);
    };

    window.addEventListener(SCANS_UPDATED_EVENT, handleScansUpdated);
    return () => {
      activeAbort?.abort();
      if (debounceTimer !== undefined) window.clearTimeout(debounceTimer);
      window.removeEventListener(SCANS_UPDATED_EVENT, handleScansUpdated);
    };
  }, [userEmail, authLoading, syncChannel]);

  const criticalAlertsCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <Layout
      activeTab={activeTab}
      setActiveTab={setActiveTab}
      systemStatus={summary?.systemStatus || "Operational"}
      criticalAlertsCount={criticalAlertsCount}
      isDarkMode={isDarkMode}
      toggleTheme={() => setIsDarkMode(!isDarkMode)}
      searchQuery={searchQuery}
      setSearchQuery={setSearchQuery}
      onLogout={() => {}}
    >
      <GuidedTour run={runTour} />
      {activeTab === "dashboard" && (
        <DashboardView
          summary={summary}
          alerts={alerts}
          networkEvents={networkEvents}
          threatIntel={threatIntel}
          phishingScans={phishingScans}
          malwareScans={malwareScans}
          emailScans={emailScans}
          onNavigate={setActiveTab}
          onOpenQuickScan={() => window.dispatchEvent(new CustomEvent('open-quick-scan'))}
        />
      )}
      <Suspense
        fallback={
          <div className="p-8 rounded-xl bg-[#0f0f10] border border-zinc-800/80 text-xs font-mono text-zinc-500">
            Loading module...
          </div>
        }
      >
        {activeTab === "phishing" && <PhishingView />}
        {activeTab === "emailPhishing" && <EmailPhishingView />}
        {activeTab === "malware" && <MalwareView />}
        {activeTab === "vulnerabilityScanner" && <VulnerabilityScannerView />}
        {activeTab === "network" && (
          <NetworkView
            onScanInThreatIntel={(ip) => {
              setSearchQuery(ip);
              setActiveTab("threatIntel");
            }}
          />
        )}
        {activeTab === "threatIntel" && <ThreatIntelView searchQuery={searchQuery} />}
        {activeTab === "alerts" && (
          <AlertsView
            onNavigate={(tab, indicator) => {
              if (indicator) setSearchQuery(indicator);
              setActiveTab(tab);
            }}
          />
        )}
        {(activeTab === "settings" || activeTab === "extension") && (
          <SettingsView
            isDarkMode={isDarkMode}
            onToggleTheme={() => setIsDarkMode((prev) => !prev)}
            initialSection={activeTab === "extension" ? "extension" : "general"}
          />
        )}
      </Suspense>
    </Layout>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <MainApp />
      </AuthProvider>
    </ErrorBoundary>
  );
}
