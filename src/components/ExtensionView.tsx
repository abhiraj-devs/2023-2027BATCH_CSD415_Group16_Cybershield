import React, { useState, useEffect } from "react";
import { Puzzle, Download, Copy, Check } from "lucide-react";

export default function ExtensionView() {
  const [extInstalled, setExtInstalled] = useState<{ installed: boolean; version?: string; name?: string }>({ installed: false });
  const [copiedApiUrl, setCopiedApiUrl] = useState(false);

  // Origin-verified handshake detection with content/handshake.ts
  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.source !== window) return;
      if (event.origin !== window.location.origin) return;
      if (event.data?.type === "CYBERSHIELD_EXT_PONG" && event.data?.installed) {
        setExtInstalled({
          installed: true,
          version: String(event.data.version || "1.0.0"),
          name: String(event.data.name || "CyberShield Guard"),
        });
      }
    };
    window.addEventListener("message", onMessage);
    window.postMessage({ type: "CYBERSHIELD_EXT_PING" }, window.location.origin);
    return () => window.removeEventListener("message", onMessage);
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="p-6 rounded-xl bg-[#0f0f10] border border-zinc-800/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <Puzzle size={21} className="text-emerald-400 shrink-0" />
            <h1 className="text-xl font-bold font-mono text-zinc-100">
              CyberShield Guard — Browser Extension (MV3)
            </h1>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold border ${
                extInstalled.installed
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                  : "bg-zinc-900 text-zinc-400 border-zinc-700"
              }`}
            >
              {extInstalled.installed
                ? `INSTALLED • v${extInstalled.version}`
                : "NOT DETECTED"}
            </span>
          </div>
          <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">
            Production Manifest V3 add-on for Microsoft Edge and Mozilla Firefox. Combines Tier-1 declarativeNetRequest blocklists with Tier-2 real-time dual-engine phishing protection before pages render.
          </p>
        </div>

        <div className="flex flex-wrap gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              navigator.clipboard.writeText(window.location.origin);
              setCopiedApiUrl(true);
              setTimeout(() => setCopiedApiUrl(false), 1800);
            }}
            className="px-3.5 py-2 rounded-lg bg-[#141416] hover:bg-[#1e1e22] text-zinc-200 font-bold text-xs font-mono flex items-center space-x-1.5 border border-zinc-700 cursor-pointer"
          >
            {copiedApiUrl ? <Check size={14} className="text-emerald-400" /> : <Copy size={14} />}
            <span>{copiedApiUrl ? "API URL Copied" : "Copy API URL"}</span>
          </button>
          <a
            href="/api/extension/download?browser=chromium"
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs font-mono flex items-center space-x-2 transition-colors"
          >
            <Download size={14} />
            <span>Microsoft Edge (.zip)</span>
          </a>
          <a
            href="/api/extension/download?browser=firefox"
            className="px-4 py-2 rounded-lg bg-white hover:bg-zinc-100 text-zinc-950 font-bold text-xs font-mono flex items-center space-x-2 transition-colors border border-zinc-200"
          >
            <Download size={14} />
            <span>Firefox (.zip)</span>
          </a>
        </div>
      </div>

      {/* Installation Guides */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {[
          {
            title: "Microsoft Edge",
            steps: [
              "Download & unzip Microsoft Edge (.zip).",
              "Open edge://extensions in a new tab.",
              "Enable Developer mode (left sidebar).",
              "Click Load unpacked & select the folder.",
            ],
          },
          {
            title: "Mozilla Firefox",
            steps: [
              "Download & unzip Firefox (.zip).",
              "Open about:debugging#/runtime/this-firefox.",
              "Click Load Temporary Add-on...",
              "Select manifest.json inside the folder.",
            ],
          },
        ].map((guide) => (
          <div key={guide.title} className="p-4 rounded-xl bg-[#0f0f10] border border-zinc-800/80 space-y-2.5">
            <h3 className="text-sm font-bold font-mono text-zinc-100">{guide.title}</h3>
            <ol className="space-y-1.5 text-xs text-zinc-400 list-decimal list-inside">
              {guide.steps.map((s, idx) => (
                <li key={idx}>{s}</li>
              ))}
            </ol>
          </div>
        ))}
      </div>
    </div>
  );
}
