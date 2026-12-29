import React, { useEffect, useState } from "react";
import { Clock } from "lucide-react";
import { apiClient, CooldownState } from "../../services/apiClient";

export default function CooldownBanner() {
  const [state, setState] = useState<CooldownState>(() => apiClient.getCooldownState());

  useEffect(() => {
    const unsubscribe = apiClient.subscribeCooldown((next) => setState(next));
    return unsubscribe;
  }, []);

  useEffect(() => {
    if (!state.active) return;
    const id = window.setInterval(() => {
      const next = apiClient.getCooldownState();
      setState(next);
    }, 1000);
    return () => window.clearInterval(id);
  }, [state.active]);

  if (!state.active || state.remainingSec <= 0) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="mb-4 px-4 py-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 font-mono text-xs flex items-center justify-between gap-3"
    >
      <div className="flex items-center gap-2">
        <Clock size={14} className="shrink-0" />
        <span>Proxy cooling down — retrying in {state.remainingSec}s</span>
      </div>
      <span className="text-[10px] text-amber-400/80 uppercase tracking-wider shrink-0">
        Serving cached data
      </span>
    </div>
  );
}
